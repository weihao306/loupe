package parser

import (
	"compress/bzip2"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"loupe/common"
	"loupe/internal/fetcher"
	"loupe/internal/logger"
	"loupe/internal/vulndb"

	"gorm.io/gorm"
)

// Ubuntu OVAL XML 结构（仅建模当前解析流程需要的字段）。
// 参考示例：data/ubuntu/com.ubuntu.focal.pkg.oval.xml.bz2。

// ubuntuOVALRoot 对应 <oval_definitions> 根节点
//
// xmlns 默认命名空间为 http://oval.mitre.org/XMLSchema/oval-definitions-5
// 为简化解析，我们通过 xml.Name.Local 以及嵌套结构，而不是显式声明命名空间前缀。

type ubuntuOVALRoot struct {
	XMLName     xml.Name           `xml:"oval_definitions"`
	Definitions []ubuntuOVALDefXML `xml:"definitions>definition"`
}

// ubuntuOVALDefXML 表示单个 <definition> 节点
// 这里只保留 class="vulnerability" 下所需的 metadata / criteria 信息。

type ubuntuOVALDefXML struct {
	Class    string             `xml:"class,attr"`
	ID       string             `xml:"id,attr"`
	Version  string             `xml:"version,attr"`
	Metadata ubuntuOVALMetadata `xml:"metadata"`
}

// ubuntuOVALMetadata 对应 <metadata>

type ubuntuOVALMetadata struct {
	Title       string             `xml:"title"`
	Description string             `xml:"description"`
	Affected    ubuntuOVALAffected `xml:"affected"`
	Advisory    ubuntuOVALAdvisory `xml:"advisory"`
}

type ubuntuOVALAffected struct {
	Family   string   `xml:"family,attr"`
	Platform []string `xml:"platform"`
}

// ubuntuOVALAdvisory 内包含多个 <cve> 元素

type ubuntuOVALAdvisory struct {
	Component      string          `xml:"component"`
	CurrentVersion string          `xml:"current_version"`
	CVEs           []ubuntuOVALCVE `xml:"cve"`
}

type ubuntuOVALCVE struct {
	ID       string `xml:",chardata"` // CVE-XXXX-YYYY
	Href     string `xml:"href,attr"`
	Priority string `xml:"priority,attr"`
	Public   string `xml:"public,attr"`
	// 解析中暂不使用的字段保留在此，便于后续扩展
	CVSSScore    string `xml:"cvss_score,attr"`
	CVSSVector   string `xml:"cvss_vector,attr"`
	CVSSSeverity string `xml:"cvss_severity,attr"`
	USNs         string `xml:"usns,attr"`
	TestRef      string `xml:"test_ref,attr"`
}

// UbuntuParser 负责解析 Ubuntu OVAL XML，并仅写入 AffectedPackage，不写入 Vulnerability。

type UbuntuParser struct {
	f  fetcher.Fetcher
	db *gorm.DB
}

func NewUbuntuParser(f fetcher.Fetcher, db *vulndb.DB) *UbuntuParser {
	return &UbuntuParser{f: f, db: db.GetOrm()}
}

// ubuntuStreamItem 表示从 Ubuntu OVAL 中解析的一条流式结果：某个 CVE 在 Ubuntu 的受影响包信息。

type ubuntuStreamItem struct {
	VulnID string
	APs    []vulndb.AffectedPackage
}

// UpsertDB 实现 Parser 接口：
//  - 调用 UbuntuFetcher.Fetch 取得本地 .xml.bz2 文件列表；
//  - 流式解析 OVAL XML，将每个 CVE 对应的 AffectedPackage 通过 channel 传输；
//  - 在 DB 中清理并重新写入 ecosystem = ubuntu 的 affected_packages 记录；
//  - 不触碰 vulnerabilities 表（由 NVD 等源维护）。

func (p *UbuntuParser) UpsertDB(ctx context.Context) error {
	items := make(chan ubuntuStreamItem, 1024)
	parseErrCh := make(chan error, 1)

	// 先删除所有 ecosystem = "ubuntu" 的 AffectedPackage，避免旧数据残留
	// AffectedPackage 含有 gorm.DeletedAt 字段，默认 Delete 为软删除；
	// 这里使用 Unscoped().Delete(...) 进行硬删除，以减少表空间占用。
	if err := p.db.WithContext(ctx).
		Where("ecosystem = ?", common.VulnSourceUbuntu).
		Unscoped().
		Delete(&vulndb.AffectedPackage{}).
		Error; err != nil {
		return fmt.Errorf("[Ubuntu] hard delete old affected packages failed: %w", err)
	} else {
		fmt.Println("[Ubuntu] hard delete old affected packages")
		logger.Info("[Ubuntu] hard delete old affected packages")
	}

	// 异步解析，结果通过 channel 推送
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
			logger.Debug("[Ubuntu] UpsertDB progress: %d affected packages written so far", countAP)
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
					return fmt.Errorf("[Ubuntu] insert affected packages failed: %w", err)
				}
				countAP += len(batch)
			}
			return nil
		}); err != nil {
			return err
		}
	}

	if err := <-parseErrCh; err != nil {
		return fmt.Errorf("[Ubuntu] parse failed: %w", err)
	}

	msg := fmt.Sprintf("[Ubuntu] UpsertDB: streamed %d affected packages (vulnerabilities untouched)\n", countAP)
	fmt.Print(msg)
	logger.Info(msg)
	return nil
}

// Parse 将本地 Ubuntu OVAL XML（bz2）解析为流式 ubuntuStreamItem。
//
// 行为：
//   - 由 UbuntuFetcher.Fetch 提供本地 .xml.bz2 文件列表；
//   - 对每个文件，使用 bzip2.Reader 解压并通过 xml.Decoder 解析；
//   - 仅处理 class="vulnerability" 的 definition，将其中的 <advisory>/<cve> 转换为 AffectedPackage。

func (p *UbuntuParser) Parse(ctx context.Context, outCh chan<- ubuntuStreamItem) error {
	raws, err := p.f.Fetch(ctx)
	if err != nil {
		return err
	}

	if len(raws) == 0 {
		fmt.Printf("[Ubuntu] no local Ubuntu OVAL XML found, nothing to parse\n")
		logger.Info("[Ubuntu] no local Ubuntu OVAL XML found, nothing to parse")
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

// parseOneFile 解析单个 Ubuntu OVAL XML（bz2）。

func (p *UbuntuParser) parseOneFile(ctx context.Context, raw fetcher.RawAdvisory, outCh chan<- ubuntuStreamItem) error {
	path, ok := raw.Metadata["file_path"]
	if !ok || path == "" {
		return fmt.Errorf("ubuntu parser: missing file_path metadata")
	}

	fmt.Printf("[Ubuntu] start parse ubuntu OVAL XML: %s\n", path)
	logger.Info("[Ubuntu] start parse ubuntu OVAL XML: %s", path)

	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("ubuntu parser: open file %s: %w", path, err)
	}
	defer file.Close()

	bzr := bzip2.NewReader(file)

	// 将解压后的 XML 全量解析为内存结构。Ubuntu OVAL 文件体积相对可控，
	// 如后续遇到性能问题，可改为基于 xml.Decoder.Token 的流式解析。
	dec := xml.NewDecoder(bzr)
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		// Canonical 官方 OVAL 使用 UTF-8，直接返回输入即可。
		return input, nil
	}

	var root ubuntuOVALRoot
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("ubuntu parser: decode xml %s: %w", path, err)
	}

	// 遍历 definitions，仅处理 class="vulnerability" 的条目。
	var totalVulns int
	lastLog := time.Now()

	for _, def := range root.Definitions {
		if strings.ToLower(strings.TrimSpace(def.Class)) != "vulnerability" {
			continue
		}

		apsByCVE := p.buildAPsFromDefinition(&def)
		for cveID, aps := range apsByCVE {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}

			if !strings.HasPrefix(strings.ToUpper(cveID), "CVE-") {
				continue
			}
			if len(aps) == 0 {
				continue
			}

			totalVulns++
			if totalVulns%1000 == 0 || time.Since(lastLog) > 10*time.Second {
				fmt.Printf("[Ubuntu] parsing OVAL %s: processed %d CVEs with affected packages\n", path, totalVulns)
				logger.Debug("[Ubuntu] parsing OVAL %s: processed %d CVEs with affected packages", path, totalVulns)
				lastLog = time.Now()
			}

			outCh <- ubuntuStreamItem{VulnID: cveID, APs: aps}
		}
	}

	fmt.Printf("[Ubuntu] finished parsing ubuntu OVAL XML %s: total %d CVEs with affected packages\n", path, totalVulns)
	logger.Info("[Ubuntu] finished parsing ubuntu OVAL XML %s: total %d CVEs with affected packages", path, totalVulns)

	return nil
}

// buildAPsFromDefinition 将单个 OVAL definition 中的 <advisory>/<cve> 转换为统一的 AffectedPackage 列表。
// 返回 map[cveID][]AffectedPackage，方便后续按 CVE 维度进行写入。

func (p *UbuntuParser) buildAPsFromDefinition(def *ubuntuOVALDefXML) map[string][]vulndb.AffectedPackage {
	apsByCVE := make(map[string][]vulndb.AffectedPackage)

	pkgName := strings.TrimSpace(def.Metadata.Title)
	if pkgName == "" {
		// 某些 definition 可能没有合理的 title，此时尝试从 advisory.component 获取
		if def.Metadata.Advisory.Component != "" {
			pkgName = strings.TrimSpace(def.Metadata.Advisory.Component)
		}
	}
	if pkgName == "" {
		return apsByCVE
	}

	// 从 affected.platform 中推断 Ubuntu 版本，例如 "Ubuntu 20.04 LTS" -> "20.04"；
	// 优先使用 common.UbuntuReleaseMap 的反向映射，否则保留原始字符串。
	osVersion := ""
	if len(def.Metadata.Affected.Platform) > 0 {
		firstPlatform := strings.TrimSpace(def.Metadata.Affected.Platform[0])
		osVersion = UbuntuPlatformToVersion(firstPlatform)
		if osVersion == "" {
			osVersion = firstPlatform
		}
	}

	// 当前版本（已修复版本），来自 advisory.current_version。
	fixedVer := strings.TrimSpace(def.Metadata.Advisory.CurrentVersion)
	versionConstraint := ""
	if fixedVer == "" {
		// 未提供修复版本，视为所有版本受影响
		versionConstraint = "*"
	} else {
		versionConstraint = "<" + fixedVer
	}

	// 统一 repository 字段：使用 component 作为仓库名称（如 main/universe）。
	repo := strings.TrimSpace(def.Metadata.Advisory.Component)

	for _, cve := range def.Metadata.Advisory.CVEs {
		cveID := strings.TrimSpace(cve.ID)
		if cveID == "" {
			continue
		}

		ap := vulndb.AffectedPackage{
			VulnID:            cveID,
			PackageName:       pkgName,
			Ecosystem:         string(common.VulnSourceUbuntu),
			OSFamily:          common.OSUbuntu,
			OSVersion:         osVersion,
			Repository:        repo,
			FixedVersion:      fixedVer,
			VersionConstraint: versionConstraint,
		}

		apsByCVE[cveID] = append(apsByCVE[cveID], ap)
	}

	// 为了更稳定的写入顺序，对每个 CVE 下的 AffectedPackage 做一个排序（按包名+OSVersion）。
	for cveID, aps := range apsByCVE {
		sort.Slice(aps, func(i, j int) bool {
			if aps[i].PackageName == aps[j].PackageName {
				return aps[i].OSVersion < aps[j].OSVersion
			}
			return aps[i].PackageName < aps[j].PackageName
		})
		apsByCVE[cveID] = aps
	}

	return apsByCVE
}

// UbuntuPlatformToVersion 尝试从 Ubuntu OVAL 的 platform 字符串推导出标准化的 OSVersion。
// 例如："Ubuntu 20.04 LTS" -> "20.04"。

func UbuntuPlatformToVersion(platform string) string {
	platform = strings.TrimSpace(strings.ToLower(platform))
	if platform == "" {
		return ""
	}

	// 优先通过 common.UbuntuReleaseMap 的反向映射来识别，例如：
	//   common.UbuntuReleaseMap["focal"] = "20.04"
	// 这里简单匹配版本号片段。
	for _, ver := range common.UbuntuReleaseMap {
		if strings.Contains(platform, strings.ToLower(ver)) {
			return ver
		}
	}

	// 简单回退：提取第一个形如 "NN.NN" 的片段
	fields := strings.Fields(platform)
	for _, f := range fields {
		if len(f) == 5 && f[2] == '.' {
			return f
		}
	}

	return ""
}
