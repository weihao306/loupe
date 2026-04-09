package matcher

import (
	"context"
	"strings"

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
	logger.InfoCtx(ctx, "alpine matcher start", "os_family", inv.OS.ID, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))

	for _, pkg := range inv.Packages {
		logger.DebugCtx(ctx, "matching alpine package", "name", pkg.Name, "version", pkg.Version)

		req := &vulndb.PackageKey{
			PackageName:    pkg.Name,
			PackageVersion: pkg.Version,
			OSFamily:       inv.OS.ID,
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

			match, err := matchVersion(pkg.Version, ap.VersionConstraint, compareApkVersion)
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

// compareApkVersion 对 apk 风格版本号进行比较。
// 支持形如 "1.2.3-r1"、"2.0"、"3.10.0_alpha" 的粗略比较：先以 '-' 拆 release，主版本以 '.' 拆；
// 数字部分按整数比较，字符串部分按字典序比较。
// 返回值：-1（pkg < target）、0（相等）、1（pkg > target）。
func compareApkVersion(v1, v2 string) int {
	splitVersion := func(v string) (core []string, release []string) {
		parts := strings.SplitN(v, "-", 2)
		core = strings.Split(parts[0], ".")
		if len(parts) > 1 {
			release = strings.Split(parts[1], ".")
		}
		return
	}

	core1, rel1 := splitVersion(v1)
	core2, rel2 := splitVersion(v2)

	if cmp := compareVersionSegments(core1, core2); cmp != 0 {
		return cmp
	}
	return compareVersionSegments(rel1, rel2)
}

// compareVersionSegments 比较两个版本片段列表。
// 优先比较数字；当无法解析为数字时按字典序比较。
func compareVersionSegments(a, b []string) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		var s1, s2 string
		if i < len(a) {
			s1 = a[i]
		}
		if i < len(b) {
			s2 = b[i]
		}

		if s1 == s2 {
			continue
		}

		isNum1 := isNumeric(s1)
		isNum2 := isNumeric(s2)
		if isNum1 && isNum2 {
			cmp := compareNumericString(s1, s2)
			if cmp != 0 {
				return cmp
			}
			continue
		}

		if isNum1 {
			return 1
		}
		if isNum2 {
			return -1
		}

		if s1 < s2 {
			return -1
		}
		return 1
	}
	return 0
}
