package matcher

import (
	"context"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

type Matcher interface {
	MatchInventory(ctx context.Context, inv *inventory.Inventory) ([]vulndb.MatchedVuln, error)
}

type VulnStore interface {
	FindVulnsForPackage(ctx context.Context, key vulndb.PackageKey) ([]vulndb.MatchedVuln, error)
}
