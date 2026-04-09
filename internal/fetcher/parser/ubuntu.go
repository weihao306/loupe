package parser

import (
	"context"
	"loupe/internal/fetcher"
	"loupe/internal/vulndb"

	"gorm.io/gorm"
)

type UbuntuParser struct {
	f  fetcher.Fetcher
	db *gorm.DB
}

func NewUbuntuParser(f fetcher.Fetcher, db *vulndb.DB) *UbuntuParser {
	return &UbuntuParser{f: f, db: db.GetOrm()}
}

func (p *UbuntuParser) UpsertDB(ctx context.Context) error {
	p.f.Fetch(ctx)
	return nil
}
