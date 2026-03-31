package matcher

import (
	"context"
	"fmt"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
	"os"
)

type AlpineMatcher struct {
	db *vulndb.DB
}

func NewAlpineMatcher(db *vulndb.DB) *AlpineMatcher {
	return &AlpineMatcher{
		db: db,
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

		affectedPkgs, err := m.db.FindAffectedPackage(ctx, *req)
		if err != nil {
			fmt.Print(err.Error())
			continue
		}

		for _, ap := range affectedPkgs {
			match, err := matchVersion(pkg.Version, ap.VersionConstraint)
			if err != nil {
				fmt.Fprintf(os.Stderr, "match version failed for vuln %s: %v\n", ap.VulnID, err)
				continue
			}
			if !match {
				continue
			}
			vuln, err := m.db.FindVulnByID(ctx, ap.VulnID)
			if err != nil {
				fmt.Fprintf(os.Stderr, "get vuln info failed %s\n", err)
				continue
			}
			res = append(res, vulndb.MatchedVuln{
				Vulnerability:   *vuln,
				AffectedPackage: ap,
			})
		}
	}
	return res, nil
}
