package vulndb

import (
	"fmt"
	"loupe/common"
	"loupe/internal/fetcher"
)

func NewParser(vulnSource string, f fetcher.Fetcher, db *DB) (any, error) {
	switch vulnSource {
	case common.VulnSourceAlpine:
		return NewAlpineParser(f, db), nil
	case common.VulnSourceNVD:
		return NewNVDParser(f, db), nil
	default:
		return nil, fmt.Errorf("unsupport vuln source: %s", vulnSource)
	}
}
