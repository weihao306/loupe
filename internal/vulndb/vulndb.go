package vulndb

import (
	"context"
	"errors"
	"fmt"
	"loupe/common"
	"strings"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

type DB struct {
	orm *gorm.DB
}

func (db *DB) GetOrm() *gorm.DB {
	return db.orm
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

	// 使用自定义 gormLoggerAdapter，将 SQL 日志（尤其是慢查询）
	// 统一转发到 internal/logger：
	//   - Error: applog.ErrorCtx
	//   - 慢查询 >=200ms: applog.WarnCtx
	//   - 其他 Info: applog.InfoCtx
	orm, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: newGormLoggerAdapter(
			logger.Info,          // 至少 Info，才能捕获慢查询
			200*time.Millisecond, // 慢查询阈值
		),
	})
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

// FindAffectedPackage 查找包对应的漏洞（仅按名称/OS 过滤，不做版本匹配）
//
// 匹配规则：
//  1. 精确匹配当前 OS 的记录（os_family = pkg.OSFamily 且 os_version = pkg.OSVersion）。
//  2. 如果找不到任何记录，再回退匹配通用记录（os_family = common.OSGeneric，os_version 为空或通配）。
func (db *DB) FindAffectedPackage(ctx context.Context, pkg PackageKey) ([]AffectedPackage, error) {
	if pkg.PackageName == "" {
		return nil, fmt.Errorf("package name is required")
	}

	var affected []AffectedPackage

	// 1) 优先按具体 OS 精确匹配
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

	// 2) 如果没有命中，则回退到通用记录（OSGeneric）
	if len(affected) == 0 {
		fallbackQuery := db.orm.WithContext(ctx).
			Where("package_name = ?", pkg.PackageName).
			Where("os_family = ?", common.OSGeneric)

		// 通用记录通常不区分 OS 版本，这里不再按 os_version 过滤
		var genericAffected []AffectedPackage
		if err := fallbackQuery.Find(&genericAffected).Error; err != nil {
			return nil, fmt.Errorf("query generic affected packages failed: %w", err)
		}

		affected = append(affected, genericAffected...)
	}

	return affected, nil
}

func (db *DB) FindVulnByID(ctx context.Context, vulnID string) (*Vulnerability, error) {
	if vulnID == "" {
		return &Vulnerability{}, fmt.Errorf("vuln id is empty")
	}
	var vuln Vulnerability
	query := db.orm.WithContext(ctx).Where("id = ?", vulnID)
	if err := query.Find(&vuln).Error; err != nil {
		return &Vulnerability{}, fmt.Errorf("find vulnerability info failed: %s", err)
	}
	return &vuln, nil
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

// GetSourceMeta 查询指定 feed 的 SourceMetaVersion 记录。
func (db *DB) GetSourceMeta(ctx context.Context, vulnSource string, feedName string) (*SourceMetaVersion, error) {
	var meta SourceMetaVersion
	if err := db.orm.WithContext(ctx).
		Where("source = ? AND feed_name = ?", vulnSource, feedName).
		First(&meta).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get source meta failed (feed=%s): %w", feedName, err)
	}
	return &meta, nil
}

// UpsertSourceMeta 插入或更新指定 feed 的 SourceMetaVersion 记录。
func (db *DB) UpsertSourceMeta(ctx context.Context, meta *SourceMetaVersion) error {
	if meta == nil || strings.TrimSpace(meta.FeedName) == "" {
		return fmt.Errorf("empty source meta feed name")
	}

	if strings.TrimSpace(meta.Source) == "" {
		return fmt.Errorf("empty source for meta feed=%s", meta.FeedName)
	}

	// 使用 (source, feed_name) 作为唯一键做真正的 UPSERT。
	if err := db.orm.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "source"}, {Name: "feed_name"}},
			DoUpdates: clause.AssignmentColumns([]string{"last_modified", "checksum", "updated_at"}),
		}).
		Create(meta).Error; err != nil {
		return fmt.Errorf("upsert source meta failed (feed=%s): %w", meta.FeedName, err)
	}
	return nil
}
