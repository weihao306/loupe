package matcher

import (
	"context"
	"fmt"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

type AlpineMatcher struct {
	store *AlpineStore
}

func NewAlpineMatcher(db *vulndb.DB) *AlpineMatcher {
	return &AlpineMatcher{
		store: NewAlpineStore(db),
	}
}

func (m *AlpineMatcher) MatchInventory(ctx context.Context, inv *inventory.Inventory) (res []vulndb.MatchedVuln, err error) {
	for _, pkg := range inv.Packages {
		req := &vulndb.PackageKey{
			PackageName:    pkg.Name,
			PackageVersion: pkg.Version,
			OSFamily:       inv.OS.Name,
			OSVersion:      inv.OS.Version,
		}
		matchedVuln, err := m.store.FindVulnsForPackage(ctx, *req)
		if err != nil {
			fmt.Print(err.Error())
			continue
		}
		res = append(res, matchedVuln...)
	}
	return res, nil
}

type AlpineStore struct {
	db *vulndb.DB
}

func NewAlpineStore(db *vulndb.DB) *AlpineStore {
	return &AlpineStore{db: db}
}

func (s *AlpineStore) FindVulnsForPackage(ctx context.Context, key vulndb.PackageKey) (res []vulndb.MatchedVuln, err error) {
	return s.db.FindVulnsForPackage(ctx, key)
}
