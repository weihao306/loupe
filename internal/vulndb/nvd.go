package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"loupe/internal/fetcher"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// NVD v2 JSON struct NVD 响应顶层结构
// 对应 NVD v2 接口返回的 JSON 数据（无论来源是 API 还是 JSON 2.0 Feeds）
// https://nvd.nist.gov/developers/vulnerabilities-v2
// https://nvd.nist.gov/vuln/data-feeds#JSON_FEED
//
// JSON 2.0 Feeds 的结构与 v2 API 在 vulnerabilities[*].cve 这一层是一致的，
// 因此仍沿用原来的 nvdResponse / CVEItem 定义。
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
	return &NVDParser{f: f, db: db.orm}
}

// ParsePage 解析一批 RawAdvisory JSON 为内部结构。
// 注意：在使用 JSON 2.0 Feeds 模式时，每个 RawAdvisory 对应一个完整的
// nvdcve-2.0-*.json 文件（可能包含大量 CVE）。
func (p *NVDParser) ParsePage(raws []fetcher.RawAdvisory) (vs []Vulnerability, as []AffectedPackage, err error) {
	for _, raw := range raws {
		var resp nvdResponse
		if err := json.Unmarshal(raw.Payload, &resp); err != nil {
			// 解析失败时仅打印日志，不中断整个批次
			fmt.Printf("ERROR: unmarshal nvd advisory failed (file=%s): %v\n", raw.Metadata["file_path"], err)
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

// Parse 将 NVD 本地 JSON 2.0 Feeds 解析为内部统一结构。
//
// 由于 NVDFetcher 已经不再做远程分页，而是直接从本地目录读取所有
// nvdcve-2.0-*.json.gz，因此这里也不再需要分页参数和翻页控制，
// 直接调用 Fetcher.Fetch 即可。
func (p *NVDParser) Parse(ctx context.Context, opt fetcher.Options) (vs []Vulnerability, as []AffectedPackage, err error) {
	raws, err := p.f.Fetch(ctx, opt)
	if err != nil {
		return nil, nil, err
	}

	fmt.Printf("[NVD] start parsing local JSON 2.0 feeds\n")

	if len(raws) == 0 {
		fmt.Printf("[NVD] no local NVD feeds found, nothing to parse\n")
		return nil, nil, nil
	}

	fmt.Printf("[NVD] fetched %d local NVD feed file(s)\n", len(raws))

	pageVs, pageAs, err := p.parsePageConcurrent(raws)
	if err != nil {
		return nil, nil, err
	}

	vs = append(vs, pageVs...)
	as = append(as, pageAs...)

	return vs, as, nil
}

// UpsertDB 从本地 NVD JSON 2.0 Feeds 解析漏洞数据并写入数据库（插入或更新）。
//
// 语义：
//   - 对于已存在的漏洞（同 ID），执行更新（覆盖 Summary、Detail、CVSS 等字段）；
//   - 对于不存在的漏洞，执行插入；
//   - AffectedPackage 采用简单策略：先删除 ecosystem="nvd" 的所有记录，再批量插入最新的。
func (p *NVDParser) UpsertDB(ctx context.Context, opt fetcher.Options) error {
	vs, as, err := p.Parse(ctx, opt)
	if err != nil {
		return fmt.Errorf("[NVD] parse local feeds failed: %w", err)
	}
	if len(vs) == 0 {
		fmt.Printf("[NVD] UpsertDB: no vulnerabilities parsed from local feeds\n")
		return nil
	}

	fmt.Printf("[NVD] UpsertDB: parsed %d vulnerabilities, %d affected packages\n", len(vs), len(as))

	return p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// 1) upsert vulnerabilities
		for _, v := range vs {
			if err := tx.Save(&v).Error; err != nil {
				return fmt.Errorf("[NVD] upsert vulnerability %s failed: %w", v.ID, err)
			}
		}

		// 2) upsert affected packages：简单策略：
		//    - 先删除所有 ecosystem = "nvd" 的 AffectedPackage 记录；
		//    - 再插入当前批次解析出的最新记录。
		if err := tx.Where("ecosystem = ?", "nvd").Delete(&AffectedPackage{}).Error; err != nil {
			return fmt.Errorf("[NVD] delete old affected packages failed: %w", err)
		}
		if len(as) > 0 {
			if err := tx.Create(&as).Error; err != nil {
				return fmt.Errorf("[NVD] insert affected packages failed: %w", err)
			}
		}

		return nil
	})
}

// parsePageConcurrent 对一批 raws 做并发解析。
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
		vs  []Vulnerability
		as  []AffectedPackage
		err error
	}

	jobs := make(chan fetcher.RawAdvisory, len(raws))
	results := make(chan result, len(raws))

	for i := 0; i < workerNum; i++ {
		go func() {
			for raw := range jobs {
				pageVs, pageAs, err := p.ParsePage([]fetcher.RawAdvisory{raw})
				results <- result{vs: pageVs, as: pageAs, err: err}
			}
		}()
	}

	for _, r := range raws {
		jobs <- r
	}
	close(jobs)

	var (
		allVs []Vulnerability
		allAs []AffectedPackage
	)

	for i := 0; i < len(raws); i++ {
		res := <-results
		if res.err != nil {
			return nil, nil, res.err
		}
		allVs = append(allVs, res.vs...)
		allAs = append(allAs, res.as...)
	}

	return allVs, allAs, nil
}

// GetNVDMeta 查询指定 feed 的 SourceMetaVersion 记录（Source 固定为 "nvd"）。
func (db *DB) GetNVDMeta(ctx context.Context, feedName string) (*SourceMetaVersion, error) {
	var meta SourceMetaVersion
	if err := db.orm.WithContext(ctx).
		Where("source = ? AND feed_name = ?", "nvd", feedName).
		First(&meta).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get NVD meta failed (feed=%s): %w", feedName, err)
	}
	return &meta, nil
}

// UpsertNVDMeta 插入或更新指定 feed 的 SourceMetaVersion 记录（Source 固定为 "nvd"）。
func (db *DB) UpsertNVDMeta(ctx context.Context, meta *SourceMetaVersion) error {
	if meta == nil || strings.TrimSpace(meta.FeedName) == "" {
		return fmt.Errorf("empty NVD meta feed name")
	}
	meta.Source = "nvd"

	// 使用 (source, feed_name) 作为唯一键做真正的 UPSERT，避免重复 INSERT 触发唯一约束。
	if err := db.orm.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "source"}, {Name: "feed_name"}},
			DoUpdates: clause.AssignmentColumns([]string{"last_modified", "checksum", "updated_at"}),
		}).
		Create(meta).Error; err != nil {
		return fmt.Errorf("upsert NVD meta failed (feed=%s): %w", meta.FeedName, err)
	}
	return nil
}

// nvdMetaStoreAdapter 将 DB 的 SourceMetaVersion 封装成 fetcher.NVDMetaStore
type nvdMetaStoreAdapter struct {
	db *DB
}

// NewNVDMetaStore 对外提供一个 fetcher.NVDMetaStore 实现
func NewNVDMetaStore(db *DB) fetcher.NVDMetaStore {
	return &nvdMetaStoreAdapter{db: db}
}

// GetNVDMeta 实现 fetcher.NVDMetaStore 接口，从 DB 读取并转换成 NVDMetaRecord
func (a *nvdMetaStoreAdapter) GetNVDMeta(ctx context.Context, feedName string) (*fetcher.NVDMetaRecord, error) {
	meta, err := a.db.GetNVDMeta(ctx, feedName)
	if err != nil || meta == nil {
		return nil, err
	}
	return &fetcher.NVDMetaRecord{
		FeedName:         meta.FeedName,
		LastModifiedDate: meta.LastModified,
		SHA256:           meta.Checksum,
	}, nil
}

// UpsertNVDMeta 实现 fetcher.NVDMetaStore 接口，将 NVDMetaRecord 写入 DB
func (a *nvdMetaStoreAdapter) UpsertNVDMeta(ctx context.Context, rec *fetcher.NVDMetaRecord) error {
	if rec == nil {
		return fmt.Errorf("nil NVD meta record")
	}

	meta := &SourceMetaVersion{
		FeedName:     rec.FeedName,
		LastModified: rec.LastModifiedDate,
		Checksum:     rec.SHA256,
	}
	return a.db.UpsertNVDMeta(ctx, meta)
}
