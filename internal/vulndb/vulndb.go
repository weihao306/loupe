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
