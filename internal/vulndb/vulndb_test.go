package vulndb

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDB_MigrateAndValidate_EmptyDBShouldFailValidate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vuln.db")

	db, err := Open(dbPath, "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// no vuln records => validate should fail
	if err := db.Validate(ctx); err == nil {
		t.Fatalf("expected validate error for empty vulnerabilities")
	}

	// insert 1 vuln record to satisfy Validate
	if err := db.orm.WithContext(ctx).Create(&Vulnerability{ID: "CVE-TEST-1", Source: "test"}).Error; err != nil {
		t.Fatalf("insert vuln: %v", err)
	}
	if err := db.Validate(ctx); err != nil {
		t.Fatalf("validate: %v", err)
	}

	// ensure db file exists
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected db file to exist: %v", err)
	}
}
