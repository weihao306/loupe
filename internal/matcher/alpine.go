package matcher

import (
	"context"
	"loupe/internal/inventory"
	"loupe/internal/logger"
	"loupe/internal/vulndb"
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
	logger.InfoCtx(ctx, "alpine matcher start", "os_family", inv.OS.Family, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))

	for _, pkg := range inv.Packages {
		logger.DebugCtx(ctx, "matching alpine package", "name", pkg.Name, "version", pkg.Version)

		req := &vulndb.PackageKey{
			PackageName:    pkg.Name,
			PackageVersion: pkg.Version,
			OSFamily:       inv.OS.Family,
			OSVersion:      "v" + inv.OS.Version,
		}

		logger.DebugCtx(ctx, "query affected packages", "package_key", req)

		affectedPkgs, err := m.db.FindAffectedPackage(ctx, *req)
		if err != nil {
			logger.ErrorCtx(ctx, "find affected package failed", "err", err, "package_key", req)
			continue
		}

		logger.DebugCtx(ctx, "affected packages found", "count", len(affectedPkgs))

		for _, ap := range affectedPkgs {
			logger.DebugCtx(ctx, "checking vuln version constraint", "vuln_id", ap.VulnID, "constraint", ap.VersionConstraint)

			match, err := matchVersion(pkg.Version, ap.VersionConstraint)
			if err != nil {
				logger.ErrorCtx(ctx, "match version failed", "vuln_id", ap.VulnID, "err", err)
				continue
			}
			if !match {
				logger.DebugCtx(ctx, "package version not affected", "vuln_id", ap.VulnID)
				continue
			}

			vuln, err := m.db.FindVulnByID(ctx, ap.VulnID)
			if err != nil {
				logger.ErrorCtx(ctx, "get vuln info failed", "vuln_id", ap.VulnID, "err", err)
				continue
			}

			logger.DebugCtx(ctx, "vulnerability matched", "vuln_id", ap.VulnID, "pkg_name", pkg.Name, "pkg_version", pkg.Version)

			res = append(res, vulndb.MatchedVuln{
				Vulnerability:   *vuln,
				AffectedPackage: ap,
			})
		}
	}

	logger.DebugCtx(ctx, "alpine matcher done", "matched_vuln_count", len(res))

	return res, nil
}
