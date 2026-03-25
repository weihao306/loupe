package vulndb

import (
	"time"

	"gorm.io/gorm"
)

// Vulnerability 表示单条漏洞记录的元数据
// 包含漏洞 ID、来源、概要、严重性、CWE、参考链接以及发布时间和更新时间等信息
type Vulnerability struct {
	ID              string         `gorm:"primaryKey;comment:漏洞ID"`                           // 漏洞唯一标识符
	Source          string         `gorm:"index:idx_severity_source,priority:1;comment:来源"`   // 漏洞来源（例如 NVD、GitHub Advisory 等）
	Summary         string         `gorm:"comment:概要"`                                        // 漏洞概要描述
	Detail          string         `gorm:"comment:详情"`                                        // 漏洞详细信息
	Severity        string         `gorm:"index:idx_severity_source,priority:2;comment:严重等级"` // 漏洞严重等级（例如 CRITICAL/HIGH/MEDIUM/LOW）
	CWE             []string       `gorm:"serializer:json;comment:CWE列表"`                     // 相关 CWE 编号列表
	References      []string       `gorm:"serializer:json;comment:参考链接"`                      // 漏洞参考链接列表（公告、补丁、讨论等）
	VulnPublishedAt time.Time      `gorm:"type:datetime;index;comment:漏洞公开时间"`                // 漏洞首次公开时间
	VulnUpdatedAt   time.Time      `gorm:"type:datetime;index;comment:漏洞更新时间"`                // 漏洞最近更新时间
	CreatedAt       time.Time      `gorm:"type:datetime;autoCreateTime;comment:记录创建时间"`       // 记录创建时间
	UpdatedAt       time.Time      `gorm:"type:datetime;autoUpdateTime;comment:记录更新时间"`       // 记录更新时间
	DeletedAt       gorm.DeletedAt `gorm:"index;comment:软删除时间"`                               // 软删除

	// ===== 非持久化扩展字段 =====
	RawID          string            `gorm:"-"` // 上游原始 ID（例如 NVD 的 CVE ID）
	CVSS           *CVSSSummary      `gorm:"-"` // 规范化的 CVSS 严重性信息
	CWEDetails     []string          `gorm:"-"` // CWE 详细描述（从 NVD Weaknesses 解析）
	ReferencesMeta []ReferenceDetail `gorm:"-"` // 结构化参考链接信息（含 Tag / Source 等）
}

// CVSSSummary 统一后的 CVSS 信息，仅内存使用，不写入数据库。
// 便于在不同数据源下提供统一的严重性摘要。
type CVSSSummary struct {
	// 首选 v3 分数（若存在），否则退回到 v2
	BaseScore    float64
	BaseSeverity string
	Vector       string
	Version      string // "3.1" / "3.0" / "2.0" 等
}

// ReferenceDetail 为更细粒度的参考链接信息，仅内存使用。
type ReferenceDetail struct {
	URL    string
	Source string
	Tags   []string
}

// AffectedPackage 表示受某个漏洞影响的软件包信息
// 包含受影响的包名、生态、版本约束、修复版本以及对应的操作系统信息等
type AffectedPackage struct {
	ID                uint           `gorm:"primaryKey;autoIncrement;comment:自增主键"`                               // 自增主键
	VulnID            string         `gorm:"index;type:varchar(64);comment:关联漏洞ID"`                               // 关联的漏洞 ID
	PackageName       string         `gorm:"type:varchar(128);index:idx_package_lookup,priority:1;comment:包名"`    // 受影响的软件包名称
	PackageVendor     string         `gorm:"type:varchar(128);index:idx_package_lookup,priority:2;comment:提供者"`   // 受影响的软件包提供者
	Ecosystem         string         `gorm:"type:varchar(32);index:idx_package_lookup,priority:3;comment:所属生态系统"` // 所属生态系统
	VersionConstraint string         `gorm:"type:varchar(255);comment:受影响版本"`                                     // 受影响的版本约束
	FixedVersion      string         `gorm:"type:varchar(64);comment:修复版本"`                                       // 修复版本
	OSFamily          string         `gorm:"type:varchar(32);index:idx_package_lookup,priority:4;comment:操作系统家族"` // 操作系统家族
	OSVersion         string         `gorm:"type:varchar(32);index:idx_package_lookup,priority:5;comment:操作系统版本"` // 操作系统版本
	Repository        string         `gorm:"type:varchar(64);comment:软件包所在仓库"`                                    // 软件包所在仓库
	CreatedAt         time.Time      `gorm:"type:datetime;autoCreateTime;comment:记录创建时间"`                         // 记录创建时间
	UpdatedAt         time.Time      `gorm:"type:datetime;autoUpdateTime;comment:记录更新时间"`                         // 记录更新时间
	DeletedAt         gorm.DeletedAt `gorm:"index;comment:软删除时间"`                                                 // 软删除

	// ===== 非持久化扩展字段 =====
	CPE string `gorm:"-"` // 原始 CPE 表达式
}

func (Vulnerability) TableName() string {
	return "vulnerabilities"
}

func (AffectedPackage) TableName() string {
	return "affected_packages"
}

type PackageKey struct {
	PackageName    string
	PackageVersion string
	OSFamily       string
	OSVersion      string
}

type MatchedVuln struct {
	Vulnerability   Vulnerability
	AffectedPackage AffectedPackage
}
