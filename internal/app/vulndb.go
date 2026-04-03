package app

import (
	"context"
	"fmt"
	"loupe/internal/fetcher"
	"loupe/internal/fetcher/parser"
	"loupe/internal/vulndb"
)

type VulnDBRequest struct {
	DataSource    string
	DBPath        string
	SkipDownloads bool
}

type VulnDBService struct {
	db *vulndb.DB
}

func NewVulnDBService() *VulnDBService {
	return &VulnDBService{}
}

func (v *VulnDBService) Init(ctx context.Context, req *VulnDBRequest) error {
	db, err := vulndb.Open(req.DBPath, "")
	if err != nil {
		return fmt.Errorf("init vulndb: open db: %w", err)
	}
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("init vulndb: migrate: %w", err)
	}
	v.db = db
	return nil
}
func (v *VulnDBService) Fetch(ctx context.Context, req *VulnDBRequest) error {
	if v.db == nil {
		if err := v.Init(ctx, req); err != nil {
			return err
		}
	}

	opts := fetcher.Options{SkipDownloads: req.SkipDownloads}

	f, err := fetcher.NewFetcher(req.DataSource, opts, v.db)
	if err != nil {
		return fmt.Errorf("new fetcher for %s failed: %w", req.DataSource, err)
	}

	p, err := parser.NewParser(req.DataSource, f, v.db)
	if err != nil {
		return fmt.Errorf("new parser for %s failed: %w", req.DataSource, err)
	}

	if err := p.UpsertDB(ctx); err != nil {
		return fmt.Errorf("upsert vulndb for %s failed: %w", req.DataSource, err)
	}

	return nil
}

func (v *VulnDBService) Stats(ctx context.Context, req *VulnDBRequest) error {
	db, err := vulndb.Open(req.DBPath, "")
	if err != nil {
		return fmt.Errorf("failed vulndb: open db: %w", err)
	}
	return db.Stats(ctx)
}
