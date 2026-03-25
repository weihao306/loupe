package vulndb

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"time"

	"loupe/internal/fetcher"

	"gorm.io/gorm"
)

// NVD v2 JSON struct NVD 响应顶层结构
// 对应 NVD v2 接口返回的 JSON 数据
// https://nvd.nist.gov/developers/vulnerabilities-v2
type nvdResponse struct {
	// Vulnerabilities 漏洞列表，每一项包含一条完整的 CVE 记录
	Vulnerabilities []struct {
		// CVE 单条 CVE 详情
		CVE CVEItem `json:"cve"`
	} `json:"vulnerabilities"`
	// totalResults, resultsPerPage, startIndex 分页参数无需解析
}

// 单条CVE记录
// 对应 NVD JSON 中 vulnerabilities[*].cve
// 只保留当前解析流程需要的关键字段
type CVEItem struct {
	ID               string `json:"id"`               // ID CVE 编号，例如 "CVE-2024-12345"
	SourceIdentifier string `json:"sourceIdentifier"` // SourceIdentifier 首次披露/维护该漏洞的来源标识
	Published        string `json:"published"`        // Published 首次公开时间（RFC3339 时间字符串）
	LastModified     string `json:"lastModified"`     // LastModified 最近一次修改时间（RFC3339 时间字符串）
	VulnStatus       string `json:"vulnStatus"`       // VulnStatus 漏洞状态，如 "Analyzed"、"Modified" 等
	// 根据 NVD v2 实际数据，cveTags 可能是字符串数组，也可能是单个字符串，
	RawCVETags     json.RawMessage `json:"cveTags"`        // 原始 cveTags 字段，可能为 string 或 []string
	CVETags        []string        `json:"-"`              // 规范化后的标签列表，由 Parse 阶段填充
	Descriptions   []LangString    `json:"descriptions"`   // Descriptions 不同语言的漏洞描述
	Metrics        Metrics         `json:"metrics"`        // Metrics 各版本 CVSS 评分信息
	Weaknesses     []Weakness      `json:"weaknesses"`     // Weaknesses 相关 CWE 弱点信息
	Configurations []Configuration `json:"configurations"` // Configurations 受影响产品/版本配置
	References     []Reference     `json:"references"`     // References 外部参考链接，如公告、补丁、PoC 等
}

// 解析nvd 返回的时间
const nvdTimeLayoutMillis = "2006-01-02T15:04:05.000"

// LangString 多语言字符串（通常用于描述、弱点说明等）
type LangString struct {
	Lang  string `json:"lang"`  // Lang 语言代码，例如 "en"、"zh-CN"
	Value string `json:"value"` // Value 对应语言的具体文本内容
}

// Metrics CVSS 评分集合
// 同时包含 CVSS v3.1 / v3.0 / v2 的评分数据
// 不同来源（source）可能提供多条评分
type Metrics struct {
	CVSSMetricV31 []CVSSMetricV3 `json:"cvssMetricV31,omitempty"` // CVSSMetricV31 CVSS v3.1 评分列表
	CVSSMetricV30 []CVSSMetricV3 `json:"cvssMetricV30,omitempty"` // CVSSMetricV30 CVSS v3.0 评分列表
	CVSSMetricV2  []CVSSMetricV2 `json:"cvssMetricV2,omitempty"`  // CVSSMetricV2  CVSS v2 评分列表
}

// CVSSMetricV3 CVSS v3.x 评分
// 通常包含来自 NVD 或供应商等不同来源的多条评分记录
type CVSSMetricV3 struct {
	Source   string     `json:"source"`   // Source 评分来源（如 "nvd@nist.gov"、厂商名称）
	Type     string     `json:"type"`     // Type   评分类型（如 "Primary" 等）
	CVSSData CVSSDataV3 `json:"cvssData"` // CVSSData 具体的 v3.x 向量与分值
	// 若需要，可加 ExploitabilityScore / ImpactScore 等字段
}

// CVSSDataV3 CVSS v3.x 向量数据
// 包含攻击复杂度、所需权限、影响范围等维度以及基础分
type CVSSDataV3 struct {
	Version               string  `json:"version"`                         // Version CVSS 版本号，例如 "3.1"
	VectorString          string  `json:"vectorString"`                    // VectorString 完整向量字符串，例如 "CVSS:3.1/AV:N/AC:L/..."
	AttackVector          string  `json:"attackVector,omitempty"`          // AttackVector 攻击向量（本地/邻接/网络等）
	AttackComplexity      string  `json:"attackComplexity,omitempty"`      // AttackComplexity 攻击复杂度
	PrivilegesRequired    string  `json:"privilegesRequired,omitempty"`    // PrivilegesRequired 所需权限级别
	UserInteraction       string  `json:"userInteraction,omitempty"`       // UserInteraction 是否需要用户交互
	Scope                 string  `json:"scope,omitempty"`                 // Scope 影响范围（是否突破边界）
	ConfidentialityImpact string  `json:"confidentialityImpact,omitempty"` // ConfidentialityImpact 对机密性影响
	IntegrityImpact       string  `json:"integrityImpact,omitempty"`       // IntegrityImpact 对完整性影响
	AvailabilityImpact    string  `json:"availabilityImpact,omitempty"`    // AvailabilityImpact 对可用性影响
	BaseScore             float64 `json:"baseScore"`                       // BaseScore 基础分
	BaseSeverity          string  `json:"baseSeverity,omitempty"`          // BaseSeverity 严重性等级，例如 "LOW" / "HIGH"
}

// CVSSMetricV2 CVSS v2 评分
// 与 v3.x 类似，也可以有来自不同来源的多条评分
type CVSSMetricV2 struct {
	Source       string     `json:"source"`                 // Source 评分来源
	Type         string     `json:"type"`                   // Type   评分类型
	CVSSData     CVSSDataV2 `json:"cvssData"`               // CVSSData 具体的 v2 向量与分值
	BaseSeverity string     `json:"baseSeverity,omitempty"` // BaseSeverity 严重性等级
}

// CVSSDataV2 CVSS v2 向量数据
type CVSSDataV2 struct {
	Version      string  `json:"version"`      // Version CVSS 版本号，例如 "2.0"
	VectorString string  `json:"vectorString"` // VectorString 完整向量字符串
	BaseScore    float64 `json:"baseScore"`    // BaseScore 基础分
}

// Weakness CWE 信息
// 对应 NVD 中与该 CVE 相关的弱点（常为 CWE 编号及说明）
type Weakness struct {
	Source      string       `json:"source"`      // Source 信息来源
	Type        string       `json:"type"`        // Type 弱点类型（通常为 "CWE"）
	Description []LangString `json:"description"` // Description 弱点描述（多语言）
}

// Configuration 受影响产品配置
// 用于描述哪些 CPE（产品/版本）在什么条件下受该漏洞影响
type Configuration struct {
	Nodes []Node `json:"nodes"` // Nodes 配置树节点列表
}

// Node 配置节点（AND/OR 组合）
// 通过 operator / negate 以及内部的 CPEMatch 列表表达布尔组合关系
type Node struct {
	Operator string     `json:"operator"` // Operator 逻辑运算符，常见为 "AND" / "OR"
	Negate   bool       `json:"negate"`   // Negate 是否取反该节点条件
	CPEMatch []CPEMatch `json:"cpeMatch"` // CPEMatch CPE 匹配条件列表
}

// CPEMatch CPE 匹配条件
// 用于描述某个具体的产品/版本是否受影响
type CPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`                      // Vulnerable 是否为受影响条目
	Criteria              string `json:"criteria"`                        // Criteria CPE 表达式，例如 "cpe:2.3:a:vendor:product:version:..."
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"` // VersionStartIncluding 受影响版本范围起始（包含）
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"` // VersionStartExcluding 受影响版本范围起始（不包含）
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`   // VersionEndIncluding 受影响版本范围结束（包含）
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`   // VersionEndExcluding 受影响版本范围结束（不包含）
	MatchCriteriaID       string `json:"matchCriteriaId,omitempty"`       // MatchCriteriaID NVD 内部匹配条件 ID
}

// Reference 参考链接
// 通常为安全公告、厂商修复信息、补丁、PoC 等外部资源
type Reference struct {
	URL    string   `json:"url"`              // URL 链接地址
	Source string   `json:"source,omitempty"` // Source 信息来源（如供应商、NVD 等）
	Tags   []string `json:"tags,omitempty"`   // Tags 标签（如 "Patch"、"Vendor Advisory" 等）
}

// NVDParser 负责将 NVD 的 RawAdvisory 解析为统一的 Vulnerability / AffectedPackage 结构。
type NVDParser struct {
	f  *fetcher.NVDFetcher
	db *gorm.DB
}

func NewNVDParser(f *fetcher.NVDFetcher, db *DB) *NVDParser {
	return &NVDParser{
		f:  f,
		db: db.orm,
	}
}

// ParsePage 解析一页 RawAdvisory JSON 为内部结构。
// 该方法不负责翻页和写库，只处理传入 raws 中的数据。
func (p *NVDParser) ParsePage(raws []fetcher.RawAdvisory) (vs []Vulnerability, as []AffectedPackage, err error) {
	for _, raw := range raws {
		var resp nvdResponse
		if err := json.Unmarshal(raw.Payload, &resp); err != nil {
			// 解析失败时仅打印日志，不中断整个批次
			fmt.Printf("ERROR: unmarshal nvd advisory failed: %v\n", err)
			continue
		}

		for _, wrap := range resp.Vulnerabilities {
			cve := wrap.CVE

			// 处理 cveTags 字段兼容 string / []string 两种形态
			if len(cve.RawCVETags) > 0 {
				var tagsArr []string
				if err := json.Unmarshal(cve.RawCVETags, &tagsArr); err == nil {
					cve.CVETags = tagsArr
				} else {
					var single string
					if err2 := json.Unmarshal(cve.RawCVETags, &single); err2 == nil {
						cve.CVETags = []string{single}
					}
				}
			}

			v := Vulnerability{
				ID:     cve.ID,
				Source: string(fetcher.SourceNVD),
			}

			// 选择英文描述作为 Summary / Detail 的主要来源
			var enDesc, firstDesc string
			for i, d := range cve.Descriptions {
				if i == 0 {
					firstDesc = d.Value
				}
				if strings.EqualFold(d.Lang, "en") {
					enDesc = d.Value
					break
				}
			}
			if enDesc == "" {
				enDesc = firstDesc
			}
			v.Summary = enDesc
			v.Detail = enDesc

			// 解析发布时间和更新时间
			if t, err := time.Parse(nvdTimeLayoutMillis, cve.Published); err == nil {
				v.VulnPublishedAt = t
			}
			if t, err := time.Parse(nvdTimeLayoutMillis, cve.LastModified); err == nil {
				v.VulnUpdatedAt = t
			}
			// 解析 CWE 编号和描述
			var cwes []string
			var cweDetails []string
			for _, w := range cve.Weaknesses {
				if !strings.EqualFold(w.Type, "CWE") {
					continue
				}
				// NVD 一般在 description.value 中包含 "CWE-79" 或 "NVD-CWE-noinfo" 等
				for _, d := range w.Description {
					val := strings.TrimSpace(d.Value)
					if val == "" {
						continue
					}
					cweDetails = append(cweDetails, val)
					// 尝试从文本中抽取 CWE-xxx 标识
					// 简化处理：直接找包含 "CWE-"
					if idx := strings.Index(strings.ToUpper(val), "CWE-"); idx >= 0 {
						candidates := val[idx:]
						// 截断到第一个空格或标点
						for i := 0; i < len(candidates); i++ {
							if candidates[i] == ' ' || candidates[i] == '\t' || candidates[i] == '\n' || candidates[i] == ':' || candidates[i] == ';' || candidates[i] == ',' {
								candidates = candidates[:i]
								break
							}
						}
						cwes = append(cwes, candidates)
					}
				}
			}
			v.CWE = cwes
			v.CWEDetails = cweDetails

			// 解析参考链接
			var refs []string
			var refsMeta []ReferenceDetail
			for _, r := range cve.References {
				if r.URL == "" {
					continue
				}
				refs = append(refs, r.URL)
				refsMeta = append(refsMeta, ReferenceDetail{
					URL:    r.URL,
					Source: r.Source,
					Tags:   r.Tags,
				})
			}
			v.References = refs
			v.ReferencesMeta = refsMeta

			// 解析 CVSS，优先使用 v3.1 -> v3.0 -> v2
			if cvss := pickBestCVSS(cve.Metrics); cvss != nil {
				v.Severity = cvss.BaseSeverity
				v.CVSS = cvss
			}

			// 额外保留原始 ID
			v.RawID = cve.ID

			vs = append(vs, v)

			// 解析受影响的软件包（AffectedPackage）
			aps := buildAffectedPkg(cve.ID, cve.Configurations)
			as = append(as, aps...)
		}
	}

	return vs, as, nil
}

// pickBestCVSS 根据 Metrics 选择最优的 CVSS 记录，统一为 CVSSSummary。
// 规则：优先 v3.1 Primary -> v3.1 任意 -> v3.0 -> v2。
func pickBestCVSS(m Metrics) *CVSSSummary {
	// helper: 从 v3 列表中找 Primary 或第一条
	pickV3 := func(list []CVSSMetricV3) *CVSSSummary {
		if len(list) == 0 {
			return nil
		}
		var chosen *CVSSMetricV3
		for i := range list {
			if strings.EqualFold(list[i].Type, "Primary") {
				chosen = &list[i]
				break
			}
		}
		if chosen == nil {
			chosen = &list[0]
		}
		return &CVSSSummary{
			BaseScore:    chosen.CVSSData.BaseScore,
			BaseSeverity: strings.ToUpper(chosen.CVSSData.BaseSeverity),
			Vector:       chosen.CVSSData.VectorString,
			Version:      chosen.CVSSData.Version,
		}
	}

	if s := pickV3(m.CVSSMetricV31); s != nil {
		return s
	}
	if s := pickV3(m.CVSSMetricV30); s != nil {
		return s
	}

	// 回退到 v2
	if len(m.CVSSMetricV2) > 0 {
		c := m.CVSSMetricV2[0]
		return &CVSSSummary{
			BaseScore:    c.CVSSData.BaseScore,
			BaseSeverity: strings.ToUpper(c.BaseSeverity),
			Vector:       c.CVSSData.VectorString,
			Version:      c.CVSSData.Version,
		}
	}

	return nil
}

// buildAffectedPkg 根据 NVD Configurations 构造 AffectedPackage 列表。
// 此处只做非常保守的解析：
//   - 仅处理 operator == "OR" 且未取反（negate=false）的简单节点
//   - 只关心 vulnerable=true 的 CPE 条目
//   - 将 CPE 中的 vendor:product 作为 PackageName，ecosystem 固定为 "nvd"，OS 家族设置为 "generic"
//   - VersionConstraint 使用 VersionStartIncluding/VersionEndExcluding 粗略拼接
//
// 这样可以先保证有基本的匹配能力，后续可逐步增强。
func buildAffectedPkg(vulnID string, configs []Configuration) []AffectedPackage {
	var result []AffectedPackage

	for _, cfg := range configs {
		for _, node := range cfg.Nodes {
			if !strings.EqualFold(node.Operator, "OR") || node.Negate {
				continue
			}
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}

				pkgVendor, pkgName, pkgVer := derivePackageNameFromCPE(m.Criteria)
				if pkgName == "" {
					continue
				}

				ap := AffectedPackage{
					VulnID:        vulnID,
					PackageName:   pkgName,
					PackageVendor: pkgVendor,
					Ecosystem:     "nvd",
					OSFamily:      "generic",
					OSVersion:     "",
					CPE:           m.Criteria,
				}

				// 构造 VersionConstraint 以及原始范围信息
				var constraintParts []string
				if m.VersionStartIncluding != "" {
					constraintParts = append(constraintParts, ">="+m.VersionStartIncluding)
				}
				if m.VersionStartExcluding != "" {
					constraintParts = append(constraintParts, ">"+m.VersionStartExcluding)
				}
				if m.VersionEndIncluding != "" {
					constraintParts = append(constraintParts, "<="+m.VersionEndIncluding)
				}
				if m.VersionEndExcluding != "" {
					constraintParts = append(constraintParts, "<"+m.VersionEndExcluding)
				}
				if len(constraintParts) == 0 {
					if pkgVer != "*" && pkgVer != "-" {
						ap.VersionConstraint = "=" + pkgVer
					} else {
						ap.VersionConstraint = pkgVer
					}
				} else {
					ap.VersionConstraint = strings.Join(constraintParts, ",")
				}

				result = append(result, ap)
			}
		}
	}

	return result
}

// derivePackageNameFromCPE 从 CPE 2.3 字符串中提取 vendor-product-version。
// 例如：cpe:2.3:a:nginx:nginx:1.20.1:... => "nginx"
// 若解析失败，则返回空字符串。
func derivePackageNameFromCPE(cpe string) (string, string, string) {
	if !strings.HasPrefix(cpe, "cpe:2.3:") {
		return "", "", ""
	}
	parts := strings.Split(cpe, ":")
	// cpe:2.3:part:vendor:product:version:... => 至少 6 段
	if len(parts) < 6 {
		return "", "", ""
	}
	vendor := parts[3]
	product := parts[4]
	version := parts[5]
	return vendor, product, version
}

// normalizePageOptions 规范化分页配置，复用在 Parse / UpsertDB 中。
func (p *NVDParser) normalizePageOptions(opt fetcher.Options) (startIndex, pageSize int, baseOpt fetcher.Options) {
	startIndex = opt.StartIndex
	pageSize = opt.PageSize
	if pageSize <= 0 {
		pageSize = p.f.PageSize
	}
	if pageSize <= 0 {
		pageSize = 2000
	}
	baseOpt = opt
	return
}

// Parse 将 NVD 数据源按页拉取并解析为内部统一结构。
func (p *NVDParser) Parse(ctx context.Context, opt fetcher.Options) (vs []Vulnerability, as []AffectedPackage, err error) {
	startIndex, pageSize, baseOpt := p.normalizePageOptions(opt)

	page := 0

	for {
		page++
		pageOpts := baseOpt
		pageOpts.StartIndex = startIndex
		pageOpts.PageSize = pageSize

		fmt.Printf("[NVD] fetching page %d (startIndex=%d, pageSize=%d)\n", page, startIndex, pageSize)

		raws, pageInfo, err := p.f.FetchFromIndex(ctx, pageOpts, startIndex, pageSize)
		if err != nil {
			return nil, nil, err
		}
		if len(raws) == 0 {
			fmt.Printf("[NVD] no more data, stop at page %d (startIndex=%d)\n", page, startIndex)
			break
		}

		fmt.Printf("[NVD] fetched page %d: totalResults=%d, startIndex=%d, resultsPerPage=%d\n",
			page, pageInfo.TotalResults, pageInfo.StartIndex, pageInfo.ResultsPerPage)

		pageVs, pageAs, err := p.ParsePage(raws)
		if err != nil {
			return nil, nil, err
		}
		vs = append(vs, pageVs...)
		as = append(as, pageAs...)

		if pageInfo.ResultsPerPage <= 0 {
			pageInfo.ResultsPerPage = pageSize
		}
		nextIndex := pageInfo.StartIndex + pageInfo.ResultsPerPage
		if nextIndex >= pageInfo.TotalResults {
			fmt.Printf("[NVD] reached last page %d (startIndex=%d, totalResults=%d)\n",
				page, pageInfo.StartIndex, pageInfo.TotalResults)
			break
		}
		startIndex = nextIndex
	}

	return vs, as, nil
}

// parsePageConcurrent 对一页 raws 做并发解析。
// 解析逻辑复用 ParsePage，行为保持一致，仅在多核上并行处理多条 RawAdvisory。
func (p *NVDParser) parsePageConcurrent(raws []fetcher.RawAdvisory) ([]Vulnerability, []AffectedPackage, error) {
	// 数据量很小时直接串行，避免 goroutine 开销
	if len(raws) <= 1 {
		return p.ParsePage(raws)
	}

	// worker 数量根据 CPU 数粗略设置，可按需抽到配置
	workerNum := runtime.NumCPU()
	if workerNum > 8 {
		workerNum = 8
	}
	if workerNum < 2 {
		workerNum = 2
	}

	type result struct {
		vs []Vulnerability
		as []AffectedPackage
	}

	rawCh := make(chan fetcher.RawAdvisory)
	resCh := make(chan result)
	// 错误通道带缓冲，避免 goroutine 阻塞
	errCh := make(chan error, workerNum)

	// 启动 worker 并发解析
	for i := 0; i < workerNum; i++ {
		go func() {
			for r := range rawCh {
				pageVs, pageAs, err := p.ParsePage([]fetcher.RawAdvisory{r})
				if err != nil {
					// 当前 ParsePage 实现不会返回错误，这里为了兼容未来改动
					errCh <- err
					return
				}
				if len(pageVs) > 0 || len(pageAs) > 0 {
					resCh <- result{vs: pageVs, as: pageAs}
				}
			}
		}()
	}

	// 投递任务
	go func() {
		for _, r := range raws {
			rawCh <- r
		}
		close(rawCh)
	}()

	var (
		allVs []Vulnerability
		allAs []AffectedPackage
		// 这里用计数控制循环终止
		doneN int
		total = len(raws)
	)

	for doneN < total {
		select {
		case err := <-errCh:
			// 收到错误立即返回
			return nil, nil, err
		case res := <-resCh:
			allVs = append(allVs, res.vs...)
			allAs = append(allAs, res.as...)
			doneN++
		}
	}

	return allVs, allAs, nil
}

func (p *NVDParser) UpsertDB(ctx context.Context, opts fetcher.Options) error {
	startIndex, pageSize, baseOpt := p.normalizePageOptions(opts)

	fmt.Printf("[NVD] probing first page for upsert (startIndex=%d, pageSize=%d)\n", startIndex, pageSize)

	firstRaws, firstInfo, err := p.f.FetchFromIndex(ctx, opts, startIndex, pageSize)
	if err != nil {
		return fmt.Errorf("fetch first nvd page failed for upsert: %w", err)
	}
	if len(firstRaws) == 0 || firstInfo.TotalResults == 0 {
		fmt.Println("[NVD] no data for upsert")
		return nil
	}

	totalResults := firstInfo.TotalResults
	if firstInfo.ResultsPerPage > 0 {
		pageSize = firstInfo.ResultsPerPage
	}
	totalPages := (totalResults + pageSize - 1) / pageSize

	fmt.Printf("[NVD] upsert concurrent: totalResults=%d, pageSize=%d, totalPages=%d\n",
		totalResults, pageSize, totalPages)

	type pageResult struct {
		page int
		vs   []Vulnerability
		as   []AffectedPackage
		err  error
	}

	pageCh := make(chan int)
	resCh := make(chan pageResult)

	workerNum := runtime.NumCPU()
	if workerNum > 8 {
		workerNum = 8
	}
	if workerNum < 2 {
		workerNum = 2
	}

	// worker：并发抓取 + 并发解析
	for i := 0; i < workerNum; i++ {
		go func() {
			for pg := range pageCh {
				// 计算该页 startIndex
				sIdx := startIndex + (pg-1)*pageSize

				opts := baseOpt
				opts.StartIndex = sIdx
				opts.PageSize = pageSize

				fmt.Printf("[NVD] [worker] fetching page %d for upsert (startIndex=%d, pageSize=%d)\n",
					pg, sIdx, pageSize)

				raws, pageInfo, err := p.f.FetchFromIndex(ctx, opts, sIdx, pageSize)
				if err != nil {
					resCh <- pageResult{
						page: pg,
						err:  fmt.Errorf("fetch nvd page failed (page=%d startIndex=%d): %w", pg, sIdx, err),
					}
					continue
				}
				if len(raws) == 0 {
					fmt.Printf("[NVD] [worker] page %d has no data for upsert\n", pg)
					resCh <- pageResult{page: pg}
					continue
				}

				fmt.Printf("[NVD] [worker] fetched page %d for upsert: totalResults=%d, startIndex=%d, resultsPerPage=%d\n",
					pg, pageInfo.TotalResults, pageInfo.StartIndex, pageInfo.ResultsPerPage)

				vs, as, err := p.parsePageConcurrent(raws)
				if err != nil {
					resCh <- pageResult{
						page: pg,
						err:  fmt.Errorf("parse nvd page failed (page=%d startIndex=%d): %w", pg, sIdx, err),
					}
					continue
				}

				resCh <- pageResult{
					page: pg,
					vs:   vs,
					as:   as,
				}
			}
		}()
	}

	// 把 2..totalPages 投递到 pageCh；page=1 用 firstRaws 直接解析
	go func() {
		for pg := 2; pg <= totalPages; pg++ {
			pageCh <- pg
		}
		close(pageCh)
	}()

	// 先处理 page=1 的解析
	fmt.Printf("[NVD] parsing first page for upsert (page=1, startIndex=%d)\n", startIndex)
	firstVs, firstAs, err := p.parsePageConcurrent(firstRaws)
	if err != nil {
		return fmt.Errorf("parse first nvd page failed for upsert: %w", err)
	}

	// 结果缓冲：page -> pageResult
	pending := make(map[int]pageResult, totalPages)
	nextPage := 1               // 下一个期待入库的页号
	remaining := totalPages - 1 // 剩余等待的 worker 结果数（2..totalPages）

	// 将第 1 页先放入 pending，后面统一按顺序入库
	pending[1] = pageResult{
		page: 1,
		vs:   firstVs,
		as:   firstAs,
	}

	// 一个小工具函数：如果 pending 里已经有 nextPage，就执行 upsert，并推进 nextPage
	upsertInOrder := func() error {
		for {
			pr, ok := pending[nextPage]
			if !ok {
				return nil
			}

			// 一页一个事务
			vs := pr.vs
			as := pr.as

			if len(vs) == 0 && len(as) == 0 {
				fmt.Printf("[NVD] page %d has no parsed vulnerabilities or affected packages, skip upsert\n", nextPage)
				delete(pending, nextPage)
				nextPage++
				continue
			}

			fmt.Printf("[NVD] start upserting page %d: %d vulnerabilities, %d affected packages\n",
				nextPage, len(vs), len(as))

			if err := p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
				for i, v := range vs {
					if err := tx.Save(&v).Error; err != nil {
						return fmt.Errorf("upsert vulnerability failed (page=%d idx=%d id=%s): %w",
							nextPage, i, v.ID, err)
					}
					if (i+1)%1000 == 0 {
						fmt.Printf("[NVD] page %d: upserted %d/%d vulnerabilities\n", nextPage, i+1, len(vs))
					}
				}
				if len(vs) > 0 {
					fmt.Printf("[NVD] page %d: finished upserting vulnerabilities: %d\n", nextPage, len(vs))
				}

				for i, ap := range as {
					if err := tx.Save(&ap).Error; err != nil {
						return fmt.Errorf(
							"upsert affected_package failed (page=%d idx=%d vuln=%s pkg=%s): %w",
							nextPage, i, ap.VulnID, ap.PackageName, err,
						)
					}
					if (i+1)%1000 == 0 {
						fmt.Printf("[NVD] page %d: upserted %d/%d affected packages\n", nextPage, i+1, len(as))
					}
				}
				if len(as) > 0 {
					fmt.Printf("[NVD] page %d: finished upserting affected packages: %d\n", nextPage, len(as))
				}
				return nil
			}); err != nil {
				return err
			}

			fmt.Printf("[NVD] page %d: DB upsert completed\n", nextPage)

			delete(pending, nextPage)
			nextPage++
		}
	}

	// 先尝试入库第 1 页
	if err := upsertInOrder(); err != nil {
		return err
	}

	// 等待其他页的解析结果
	for remaining > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case pr := <-resCh:
			if pr.err != nil {
				return pr.err
			}
			pending[pr.page] = pr
			remaining--

			if err := upsertInOrder(); err != nil {
				return err
			}
		}
	}

	// 理论上 pending 应该已清空，如有遗漏再兜底一次
	if err := upsertInOrder(); err != nil {
		return err
	}

	fmt.Println("[NVD] all pages upsert completed (concurrent fetch+parse, ordered upsert)")
	return nil
}
