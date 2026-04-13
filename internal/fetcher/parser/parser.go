package parser

import (
	"context"
	"fmt"
	"loupe/common"
	"loupe/internal/fetcher"
	"loupe/internal/vulndb"
)

type Parser interface {
	UpsertDB(ctx context.Context) error
}

func NewParser(vulnSource string, f fetcher.Fetcher, db *vulndb.DB) (Parser, error) {
	switch vulnSource {
	case common.VulnSourceAlpine:
		return NewAlpineParser(f, db), nil
	case common.VulnSourceNVD:
		return NewNVDParser(f, db), nil
	case common.VulnSourceDebian:
		return NewDebianParser(f, db), nil
	case common.VulnSourceUbuntu:
		return NewUbuntuParser(f, db), nil
	case common.VulnSourceRedhat:
		return NewRedhatParser(f, db), nil
	default:
		return nil, fmt.Errorf("unsupported vuln source: %s", vulnSource)
	}
}
