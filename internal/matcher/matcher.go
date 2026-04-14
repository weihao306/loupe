package matcher

import (
	"context"
	"fmt"
	"loupe/common"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

type Matcher interface {
	MatchInventory(ctx context.Context, inv *inventory.Inventory) ([]vulndb.MatchedVuln, error)
}

func NewMatcher(osType string, db *vulndb.DB) (Matcher, error) {
	switch osType {
	case common.OSAlpine:
		return NewAlpineMatcher(db), nil
	case common.OSDebian, common.OSUbuntu:
		return NewDebMatcher(db), nil
	case common.OSRedhat, common.OSCentOS, common.OSRocky, common.OSAlma:
		return NewRedhatMatcher(db), nil
	default:
		return nil, fmt.Errorf("unsupported os type: %s", osType)
	}
}
