package vulndb

import "time"

// Vulnerability 表示单条漏洞记录的元数据
// 包含漏洞 ID、来源、概要、严重性、CWE、参考链接以及发布时间和更新时间等信息
type Vulnerability struct {
	ID          string     // 漏洞唯一标识符
	Source      string     // 漏洞来源（例如 NVD、GitHub Advisory 等）
	Summary     string     // 漏洞概要描述
	Detail      string     // 漏洞详细信息
	Severity    string     // 漏洞严重等级（例如 CRITICAL/HIGH/MEDIUM/LOW）
	CWE         []string   // 相关 CWE 编号列表
	References  []string   // 漏洞参考链接列表（公告、补丁、讨论等）
	PublishedAt *time.Time // 漏洞首次公开时间
	UpdatedAt   *time.Time // 漏洞最近更新时间
}

// AffectedPackage 表示受某个漏洞影响的软件包信息
// 包含受影响的包名、生态、版本约束、修复版本以及对应的操作系统信息等
type AffectedPackage struct {
	VulnID            string // 关联的漏洞 ID
	PackageName       string // 受影响的软件包名称
	Ecosystem         string // 所属生态系统（例如 apk、deb、rpm、docker 等）
	VersionConstraint string // 受影响的版本约束范围（例如 ">=1.0, <1.2.3"）
	FixedVersion      string // 已修复漏洞的版本号（为空表示尚未修复）
	OSFamily          string // 操作系统家族（例如 alpine、debian、ubuntu 等）
	OSVersion         string // 操作系统版本号
	Repository        string // 软件包所在仓库（例如 main、community 等）
}
