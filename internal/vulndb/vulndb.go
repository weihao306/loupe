package vulndb

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type DB struct {
	orm *gorm.DB
}

// Validate 校验当前 DB 是否包含必须的表结构及漏洞数据
// 要求：
//   - 必须存在 vulnerabilities / affected_packages / source_meta_versions 三张表
//   - 严格要求 vulnerabilities 表中至少有一条记录；若无漏洞数据则返回错误
func (db *DB) Validate(ctx context.Context) error {
	// 1) 校验表结构是否存在
	requiredTables := []string{
		Vulnerability{}.TableName(),
		AffectedPackage{}.TableName(),
		SourceMetaVersion{}.TableName(),
	}

	for _, tbl := range requiredTables {
		// 使用 sqlite_master 检查表是否存在
		var count int64
		if err := db.orm.WithContext(ctx).
			Raw("SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?", tbl).
			Scan(&count).Error; err != nil {
			return fmt.Errorf("check table %s existence failed: %w", tbl, err)
		}
		if count == 0 {
			return fmt.Errorf("vulndb missing required table: %s", tbl)
		}
	}

	// 2) 检查是否有漏洞数据
	var vulnCount int64
	if err := db.orm.WithContext(ctx).Model(&Vulnerability{}).Limit(1).Count(&vulnCount).Error; err != nil {
		return fmt.Errorf("count vulnerabilities failed: %w", err)
	}
	if vulnCount == 0 {
		return fmt.Errorf("vulndb has no vulnerability records")
	}

	return nil
}

// Open 打开/新建sqlite
func Open(dbPath string, options string) (*DB, error) {
	dsn := fmt.Sprintf("file:%s", dbPath)
	if options != "" {
		dsn = fmt.Sprintf("%s?%s", dsn, options)
	}

	orm, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("open sqlite error: %w", err)
	}

	return &DB{orm: orm}, nil
}

// Migrate 更新sqlite表结构
func (db *DB) Migrate(ctx context.Context) error {
	if err := db.orm.WithContext(ctx).AutoMigrate(&Vulnerability{}, &AffectedPackage{}, &SourceMetaVersion{}); err != nil {
		return fmt.Errorf("failed to migrate vulndb tables: %w", err)
	}
	return nil
}

// FindVulnsForPackage 查找包对应的漏洞
func (db *DB) FindVulnsForPackage(ctx context.Context, pkg PackageKey) ([]MatchedVuln, error) {
	if pkg.PackageName == "" {
		return nil, fmt.Errorf("package name is required")
	}

	var affected []AffectedPackage
	query := db.orm.WithContext(ctx).Where("package_name = ?", pkg.PackageName)
	if pkg.OSFamily != "" {
		query = query.Where("os_family = ?", pkg.OSFamily)
	}
	if pkg.OSVersion != "" {
		query = query.Where("os_version = ?", pkg.OSVersion)
	}

	if err := query.Find(&affected).Error; err != nil {
		return nil, fmt.Errorf("query affected packages failed: %w", err)
	}

	var results []MatchedVuln
	for _, ap := range affected {
		match, err := matchVersion(pkg.PackageVersion, ap.VersionConstraint)
		if err != nil {
			return nil, fmt.Errorf("match version failed for vuln %s: %w", ap.VulnID, err)
		}
		if !match {
			continue
		}

		var vuln Vulnerability
		if err := db.orm.WithContext(ctx).Where("id = ?", ap.VulnID).First(&vuln).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				vuln = Vulnerability{ID: ap.VulnID}
			} else {
				return nil, fmt.Errorf("query vulnerability failed (id=%s): %w", ap.VulnID, err)
			}
		}

		results = append(results, MatchedVuln{Vulnerability: vuln, AffectedPackage: ap})
	}

	return results, nil
}

// Stats 统计数据库中的漏洞数量及分布
func (db *DB) Stats(ctx context.Context) error {
	// 统计总漏洞数量
	var total int64
	if err := db.orm.WithContext(ctx).Model(&Vulnerability{}).Count(&total).Error; err != nil {
		return fmt.Errorf("count vulnerabilities: %w", err)
	}

	// 按严重等级分组统计
	type severityStat struct {
		Severity string
		Count    int64
	}
	var severityStats []severityStat
	if err := db.orm.WithContext(ctx).
		Model(&Vulnerability{}).
		Select("severity, COUNT(*) as count").
		Group("severity").
		Scan(&severityStats).Error; err != nil {
		return fmt.Errorf("group by severity: %w", err)
	}

	// 按生态分组统计（从 affected_packages 表）
	type ecosystemStat struct {
		Ecosystem string
		Count     int64
	}
	var ecoStats []ecosystemStat
	if err := db.orm.WithContext(ctx).
		Model(&AffectedPackage{}).
		Select("ecosystem, COUNT(DISTINCT vuln_id) as count").
		Group("ecosystem").
		Scan(&ecoStats).Error; err != nil {
		return fmt.Errorf("group by ecosystem: %w", err)
	}

	fmt.Printf("[VulnDB Stats]\n")
	fmt.Printf("  Total vulnerabilities: %d\n", total)
	fmt.Printf("  By severity:\n")
	for _, s := range severityStats {
		if s.Severity == "" {
			s.Severity = "UNKNOWN"
		}
		fmt.Printf("    - %-8s : %d\n", s.Severity, s.Count)
	}
	fmt.Printf("  By ecosystem (distinct vuln_id):\n")
	for _, e := range ecoStats {
		if e.Ecosystem == "" {
			e.Ecosystem = "UNKNOWN"
		}
		fmt.Printf("    - %-12s : %d\n", e.Ecosystem, e.Count)
	}

	return nil
}
