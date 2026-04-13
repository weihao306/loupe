package parser

import (
	"context"
	"loupe/internal/fetcher"
	"loupe/internal/vulndb"

	"gorm.io/gorm"
)

type RedhatParser struct {
	f  fetcher.Fetcher
	db *gorm.DB
}

func NewRedhatParser(f fetcher.Fetcher, db *vulndb.DB) *RedhatParser {
	return &RedhatParser{f: f, db: db.GetOrm()}
}

func (p *RedhatParser) UpsertDB(ctx context.Context) error {
	p.Parse(ctx)
	return nil
}

func (p *RedhatParser) Parse(ctx context.Context) error {
	p.f.Fetch(ctx)

	return nil
}
