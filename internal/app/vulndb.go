package app

import (
	"context"
	"fmt"
	"loupe/internal/vulndb"
)

type VulnDBRequest struct {
	DataSource string
	DBPath     string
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

	// TODO: 根据 req.DataSource 实际实现漏洞数据抓取逻辑
	// 例如使用 fetcher 从远端拉取数据并写入 v.db

	return nil
}

func (v *VulnDBService) Stats(ctx context.Context, req *VulnDBRequest) error {
	if v.db == nil {
		if err := v.Init(ctx, req); err != nil {
			return err
		}
	}

	// TODO: 在这里使用 v.db 统计漏洞数量、按严重等级/生态等分布

	return nil
}
