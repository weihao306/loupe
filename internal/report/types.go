package report

import "time"

// VulnReport 定义漏洞报告的统一结构，用于 JSON/表格渲染。
//
//   - VulnReport：包含 OS 与若干 PackageWithVulns；
//   - PackageWithVulns：Package + []VulnEntry；
//   - VulnEntry：ID、Source、Summary、Severity、PackageVersion、VersionRange、FixedVersion。
//
// 这里直接复用 internal/vulndb 中的 MatchedVuln 作为漏洞命中条目，以减少重复结构。
type VulnReport struct {
	OS       OSView         `json:"os"`
	Packages []PackageVulns `json:"packages"`
}

// OSView 是报告中展示的 OS 信息视图。
type OSView struct {
	Family      string `json:"family"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	PackageSize int    `json:"package_count"`
	VulnSize    int    `json:"vuln_count"`
}

// PackageVulns 代表一个包以及命中的漏洞列表。
type PackageVulns struct {
	Name       string      `json:"name"`
	Version    string      `json:"version"`
	Type       string      `json:"type"`       // 对齐 inventory.Package.Type，例如 apk
	Source     string      `json:"source"`     // 仓库来源，如 main/community
	Vulnerable bool        `json:"vulnerable"` // 是否存在漏洞命中
	Vulns      []VulnEntry `json:"vulns"`
}

// VulnEntry 软件包对应的漏洞信息
type VulnEntry struct {
	ID              string    `json:"id"`          // 漏洞唯一标识符
	Source          string    `json:"source"`      // 漏洞来源（例如 NVD、GitHub Advisory 等）
	Summary         string    `json:"summary"`     // 漏洞概要描述
	Detail          string    `json:"detail"`      // 漏洞详细信息
	Severity        string    `json:"severity"`    // 漏洞严重等级（例如 CRITICAL/HIGH/MEDIUM/LOW）
	CWE             []string  `json:"cwe"`         // 相关 CWE 编号列表
	References      []string  `json:"references"`  // 漏洞参考链接列表（公告、补丁、讨论等）
	VulnPublishedAt time.Time `json:"publised_at"` // 漏洞首次公开时间
	VulnUpdatedAt   time.Time `json:"updated_at"`
}
