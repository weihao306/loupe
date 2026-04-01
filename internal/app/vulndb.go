package app

import (
	"context"
	"fmt"
	"loupe/internal/fetcher"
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

	// switch req.DataSource {
	// case string(fetcher.SourceAlpine):
	// 	alpineFetcher := fetcher.NewAlpineFetcher()
	// 	alpineFetcher.MetaStore = vulndb.NewAlpineMetaStore(v.db)
	// 	alpineParser := vulndb.NewAlpineParser(alpineFetcher, v.db)
	// 	if err := alpineParser.UpsertDB(ctx, opt); err != nil {
	// 		return fmt.Errorf("fetch alpine secdb and upsert db failed: %w", err)
	// 	}
	// 	return nil
	// case string(fetcher.SourceNVD):
	// 	nvdFetcher := fetcher.NewNVDFetcher()
	// 	nvdFetcher.MetaStore = vulndb.NewNVDMetaStore(v.db)
	// 	nvdParser := vulndb.NewNVDParser(nvdFetcher, v.db)
	// 	if err := nvdParser.UpsertDB(ctx, opt); err != nil {
	// 		return fmt.Errorf("fetch nvd advisories and upsert db failed: %w", err)
	// 	}
	// 	return nil
	// default:
	// 	return fmt.Errorf("unsupported vuln db data source: %s", req.DataSource)
	// }
	f, err := fetcher.NewFetcher(req.DataSource, opts)
	if err != nil {
		return err
	}
	_ = f
	return nil
}

func (v *VulnDBService) Stats(ctx context.Context, req *VulnDBRequest) error {
	db, err := vulndb.Open(req.DBPath, "")
	if err != nil {
		return fmt.Errorf("failed vulndb: open db: %w", err)
	}
	return db.Stats(ctx)
}
