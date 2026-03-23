package vulndb

import (
	"context"
	"fmt"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type DB struct {
	orm *gorm.DB
}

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

func (db *DB) Migrate(ctx context.Context) error {
	if err := db.orm.WithContext(ctx).AutoMigrate(&Vulnerability{}, &AffectedPackage{}); err != nil {
		return fmt.Errorf("failed to migrate vulndb tables: %w", err)
	}
	return nil
}
