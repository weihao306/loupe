package parser

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"loupe/common"
	"loupe/internal/fetcher"
	"loupe/internal/logger"
	"loupe/internal/vulndb"

	"gorm.io/gorm"
)

// RedhatParser 负责解析 Red Hat Security Data API 导出的 JSON 文件，并写入统一的 VulnDB 结构。
// 仅补充 AffectedPackage，不直接写入 Vulnerability 元数据，
// 漏洞基础信息仍由 NVD 等上游源维护。
type RedhatParser struct {
	f  fetcher.Fetcher
	db *gorm.DB
}

func NewRedhatParser(f fetcher.Fetcher, db *vulndb.DB) *RedhatParser {
	return &RedhatParser{f: f, db: db.GetOrm()}
}

// redhatStreamItem 表示从 Red Hat Security Data JSON 中解析出的流式结果。
type redhatStreamItem struct {
	VulnID string
	APs    []vulndb.AffectedPackage
}

// Security Data API /cve.json 返回的是一个 CVE 列表，每个元素结构可以参考官方文档：
//   https://access.redhat.com/documentation/en-us/red_hat_security_data_api
//
// 这里只建模解析所需的字段，主要涵盖：
//   - cve (CVE ID)
//   - affected_release: 已发布修复的产品/发行版信息
//   - package_state: 尚未修复/受影响的包状态
//   - severity / bugzilla / details 等暂不入库，仅保留在上游（NVD 等）。

type redhatCVEDocument struct {
	CVE string `json:"CVE"`

	// 来自 https://access.redhat.com/hydra/rest/securitydata/cve/CVE-XXXX.json
	// 本地导出的 /cve.json 其实是这些单条 JSON 的数组拼接，字段名保持一致。
	AffectedPackages []string `json:"affected_packages"`

	AffectedRelease []struct {
		ProductName string `json:"product_name"`
		ReleaseDate string `json:"release_date"`
		Advisory    string `json:"advisory"`
		Package     string `json:"package"`
		CPE         string `json:"cpe"`
	} `json:"affected_release"`

	PackageState []struct {
		ProductName string `json:"product_name"`
		FixState    string `json:"fix_state"`
		PackageName string `json:"package_name"`
		CPE         string `json:"cpe"`
	} `json:"package_state"`
}

// Parse 将本地 Red Hat Security Data JSON 解析为一个流，通过 outCh 持续输出解析结果。
// 行为：
//   - 由 RedhatFetcher.Fetch 提供本地 JSON 文件路径（每个文件对应一个产品/发行版）；
//   - 仅使用 Metadata["file_path"] 进行文件读取；
//   - 遍历所有 CVE 条目，按 CVE 维度输出受影响包列表；
//   - 上层 UpsertDB 仅对 affected_packages 做增删，不改动 vulnerabilities 表。
func (p *RedhatParser) Parse(ctx context.Context, outCh chan<- redhatStreamItem) error {
	raws, err := p.f.Fetch(ctx)
	if err != nil {
		return err
	}

	if len(raws) == 0 {
		fmt.Printf("[Redhat] no local Red Hat Security Data JSON found, nothing to parse\n")
		logger.Info("[Redhat] no local Red Hat Security Data JSON found, nothing to parse")
		return nil
	}

	for _, raw := range raws {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err := p.parseOneFile(ctx, raw, outCh); err != nil {
			return err
		}
	}

	return nil
}

// UpsertDB 实现 Parser 接口：解析 Red Hat Security Data JSON，并仅对 affected_packages 做更新。
// 与 Debian 一致，Vulnerability 表由 NVD 等上游源维护，不在这里写入。
func (p *RedhatParser) UpsertDB(ctx context.Context) error {
	items := make(chan redhatStreamItem, 1024)
	parseErrCh := make(chan error, 1)

	// 删除 ecosystem = "redhat" 的旧 AffectedPackage 记录，避免脏数据残留
	if err := p.db.WithContext(ctx).
		Where("ecosystem = ?", common.VulnSourceRedhat).
		Unscoped().
		Delete(&vulndb.AffectedPackage{}).
		Error; err != nil {
		return fmt.Errorf("[Redhat] delete old affected packages failed: %w", err)
	} else {
		fmt.Println("[Redhat] hard delete old affected packages")
		logger.Info("[Redhat] hard delete old affected packages")
	}

	// 异步解析
	go func() {
		defer close(items)
		if err := p.Parse(ctx, items); err != nil {
			parseErrCh <- err
			return
		}
		parseErrCh <- nil
	}()

	var countAP int
	var lastLog time.Time

	for it := range items {
		if len(it.APs) == 0 {
			continue
		}

		if time.Since(lastLog) > 10*time.Second {
			logger.Debug("[Redhat] UpsertDB progress: %d affected packages written so far\n", countAP)
			lastLog = time.Now()
		}

		if err := p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			const batchSize = 200
			for start := 0; start < len(it.APs); start += batchSize {
				end := start + batchSize
				if end > len(it.APs) {
					end = len(it.APs)
				}
				batch := it.APs[start:end]
				if err := tx.Create(&batch).Error; err != nil {
					return fmt.Errorf("[Redhat] insert affected packages failed: %w", err)
				}
				countAP += len(batch)
			}
			return nil
		}); err != nil {
			return err
		}
	}

	if err := <-parseErrCh; err != nil {
		return fmt.Errorf("[Redhat] parse failed: %w", err)
	}

	msg := fmt.Sprintf("[Redhat] UpsertDB: streamed %d affected packages (vulnerabilities untouched)\n", countAP)
	fmt.Print(msg)
	logger.Info(msg)
	return nil
}

// parseOneFile 解析单个 Security Data API 导出的 CVE JSON 文件。
//
// RedhatFetcher 当前将 /cve.json 的响应整体保存到一个本地 JSON 文件中，该文件是一个
// JSON array：[{...}, {...}, ...]，每个元素对应一个 CVE 条目。
//
// 为了与 fetcher 中 SinceYear 的处理对齐：
//   - 当 fetcher 配置 SinceYear > 0 时，文件本身已经是从该年开始的 CVE 列表，但 parser
//     仍保守地通过 CVE 编号年份做一次过滤（例如确保 >= 2014）；
//   - 当 fetcher 配置 SinceYear <= 0 时，文件可能包含所有历史 CVE，parser 可以选择是否
//     再按 CVE 年份过滤。当前实现中，若 Metadata["since_year"] 为空或 <=0，则不过滤。
func (p *RedhatParser) parseOneFile(ctx context.Context, raw fetcher.RawAdvisory, outCh chan<- redhatStreamItem) error {
	path, ok := raw.Metadata["file_path"]
	if !ok || path == "" {
		return fmt.Errorf("redhat parser: missing file_path metadata")
	}

	// 解析 fetcher 传递的 since_year（如果有）
	var sinceYear int
	if sy, ok := raw.Metadata["since_year"]; ok && sy != "" {
		if v, err := strconv.Atoi(sy); err == nil {
			sinceYear = v
		}
	}

	fmt.Printf("[Redhat] start parse Red Hat Security Data JSON: %s (since_year=%d)\n", path, sinceYear)
	logger.Info("[Redhat] start parse Red Hat Security Data JSON: %s (since_year=%d)", path, sinceYear)

	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("redhat parser: open file %s: %w", path, err)
	}
	defer file.Close()

	dec := json.NewDecoder(file)

	// 顶层是一个 JSON array
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("redhat parser: read json token from %s: %w", path, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("redhat parser: expect JSON array in %s", path)
	}

	// 统计：有“至少一个受影响包”的 CVE 条目数量，用于日志展示。
	var totalVulnsWithAP int
	lastLog := time.Now()

	for dec.More() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var doc redhatCVEDocument
		if err := dec.Decode(&doc); err != nil {
			logger.Info("[Redhat] skip invalid CVE entry in %s: %v", path, err)
			continue
		}

		cveID := strings.TrimSpace(doc.CVE)
		if cveID == "" || !strings.HasPrefix(strings.ToUpper(cveID), "CVE-") {
			// 仅处理标准 CVE ID
			continue
		}

		// 与 fetcher 中 SinceYear 语义对齐：
		//   - when sinceYear > 0: 仅保留 CVE 年份 >= sinceYear；
		//   - when sinceYear <= 0: 不做年份过滤。
		if sinceYear > 0 {
			if len(cveID) >= 9 {
				yearStr := cveID[4:8]
				year, err := strconv.Atoi(yearStr)
				if err == nil && year < sinceYear {
					continue
				}
			}
		}

		aps := p.buildAPsFromCVEDoc(cveID, &doc)
		if len(aps) == 0 {
			continue
		}

		totalVulnsWithAP++
		if totalVulnsWithAP%1000 == 0 || time.Since(lastLog) > 10*time.Second {
			fmt.Printf("[Redhat] parsing Security Data JSON %s: processed %d CVE entries with affected packages so far\n", path, totalVulnsWithAP)
			logger.Debug("[Redhat] parsing Security Data JSON %s: processed %d CVE entries with affected packages so far", path, totalVulnsWithAP)
			lastLog = time.Now()
		}

		outCh <- redhatStreamItem{VulnID: cveID, APs: aps}
	}

	// 读取 array 结束标记
	if tok, err := dec.Token(); err == nil {
		if d, ok := tok.(json.Delim); !ok || d != ']' {
			logger.Info("[Redhat] unexpected JSON ending in %s", path)
		}
	}

	fmt.Printf("[Redhat] finished parsing Red Hat Security Data JSON %s: total %d CVE entries with affected packages (since_year=%d)\n", path, totalVulnsWithAP, sinceYear)
	logger.Info("[Redhat] finished parsing Red Hat Security Data JSON %s: total %d CVE entries with affected packages (since_year=%d)", path, totalVulnsWithAP, sinceYear)

	return nil
}

// buildAPsFromCVEDoc 将单个 Security Data CVE 条目转换为统一的 AffectedPackage 列表。
// 映射策略：
//   - affected_release: 视为“已发布修复”，使用 package 字段作为 PackageName；
//   - package_state: 视为“受影响但尚未修复”，仅标记 VersionConstraint="*"；
//   - OSFamily 统一使用 common.OSRedhat；OSVersion 尝试从 product_name / cpe 里提取，
//     当前做一个保守实现，后续可扩展为严格的解析逻辑。
func (p *RedhatParser) buildAPsFromCVEDoc(cveID string, doc *redhatCVEDocument) []vulndb.AffectedPackage {
	var result []vulndb.AffectedPackage

	// 1) 优先使用 affected_packages 字段：这是 Security Data API 中列出的受影响
	//    RPM/容器镜像名称列表，语义上最贴近我们要存储的 PackageName。
	for _, name := range doc.AffectedPackages {
		pkgName := strings.TrimSpace(name)
		if pkgName == "" {
			continue
		}

		baseName := pkgName
		versionConstraint := "*"

		parts := strings.Split(pkgName, "-")
		if len(parts) >= 2 {
			// 从第二段开始找“版本起点”
			pivot := -1
			for i := 1; i < len(parts); i++ {
				seg := parts[i]
				if seg == "" {
					continue
				}
				if strings.Contains(seg, ":") { // 带 epoch
					pivot = i
					break
				}
				if seg[0] >= '0' && seg[0] <= '9' { // 以数字开头，视为版本段
					pivot = i
					break
				}
			}

			if pivot > 0 { // 至少保留第一段作为包名的一部分
				// 为了兼容 java-1.7.0-openjdk 这种包名，允许多段包名：
				// 规则：如果 pivot >= 2，则包名可以由多段组成
				if pivot >= 2 {
					baseName = strings.Join(parts[:pivot], "-")
				} else {
					baseName = parts[0]
				}
				versionConstraint = strings.Join(parts[pivot:], "-")
			}
		}

		ap := vulndb.AffectedPackage{
			VulnID:            cveID,
			PackageName:       baseName,
			Ecosystem:         string(common.VulnSourceRedhat),
			OSFamily:          common.OSRedhat,
			VersionConstraint: versionConstraint,
		}

		result = append(result, ap)
	}

	// 2) 兼容老的 affected_release 字段
	for _, ar := range doc.AffectedRelease {
		pkgName := strings.TrimSpace(ar.Package)
		if pkgName == "" {
			pkgName = strings.TrimSpace(ar.ProductName)
		}
		if pkgName == "" {
			continue
		}

		osVersion := deriveRHELOSVersion(ar.ProductName, ar.CPE)

		ap := vulndb.AffectedPackage{
			VulnID:            cveID,
			PackageName:       pkgName,
			Ecosystem:         string(common.VulnSourceRedhat),
			OSFamily:          common.OSRedhat,
			OSVersion:         osVersion,
			VersionConstraint: "*",
		}

		result = append(result, ap)
	}

	// 3) package_state: 受影响但未修复或其它状态
	for _, ps := range doc.PackageState {
		pkgName := strings.TrimSpace(ps.PackageName)
		if pkgName == "" {
			pkgName = strings.TrimSpace(ps.ProductName)
		}
		if pkgName == "" {
			continue
		}

		fixState := strings.ToLower(strings.TrimSpace(ps.FixState))
		// 简单过滤明显未受影响的状态
		if strings.Contains(fixState, "not affected") || strings.Contains(fixState, "will not fix") {
			continue
		}

		osVersion := deriveRHELOSVersion(ps.ProductName, ps.CPE)

		ap := vulndb.AffectedPackage{
			VulnID:            cveID,
			PackageName:       pkgName,
			Ecosystem:         string(common.VulnSourceRedhat),
			OSFamily:          common.OSRedhat,
			OSVersion:         osVersion,
			VersionConstraint: "*",
		}

		result = append(result, ap)
	}

	return result
}

// deriveRHELOSVersion 尝试从 product_name 或 CPE 中推导 RHEL 版本号，例如 "7", "8", "9"。
// 如果解析失败，则返回空字符串，由上游调用处决定如何处理。
func deriveRHELOSVersion(productName, cpe string) string {
	// 1) 从 product_name 中找类似 "Red Hat Enterprise Linux 8" / "Red Hat Enterprise Linux 9"。
	lowerName := strings.ToLower(productName)
	for _, v := range []string{"3", "4", "5", "6", "7", "8", "9"} {
		if strings.Contains(lowerName, "enterprise linux "+v) || strings.HasSuffix(lowerName, " rhel "+v) {
			return v
		}
	}

	// 2) 尝试从 CPE 中提取，例如 cpe:/o:redhat:enterprise_linux:8::baseos
	parts := strings.Split(cpe, ":")
	if len(parts) >= 5 {
		version := strings.TrimSpace(parts[4])
		if version != "" {
			return version
		}
	}

	return ""
}
