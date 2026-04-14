package matcher

import (
	"context"
	"strings"

	"loupe/common"
	"loupe/internal/inventory"
	"loupe/internal/logger"
	"loupe/internal/vulndb"
)

type RedhatMatcher struct {
	db *vulndb.DB
}

func NewRedhatMatcher(db *vulndb.DB) *RedhatMatcher {
	return &RedhatMatcher{db: db}
}

// MatchInventory 针对 RHEL 及 RedHat-like 发行版，根据 vulndb 中 RedHat 源的
// affected_packages 记录进行匹配。
//
// 版本比较语义：
//   - 使用 RPM 风格的版本比较（epoch:version-release），实现见 compareRpmVersion；
//   - AffectedPackage.VersionConstraint 为 Security Data API 中解析出的版本约束，
//     可以是："*"、单一版本 "1.2.3-4"、或带比较符 "<1.2.3-4,>=1.0" 等，
//     由通用 matchVersion 解析并调用 compareRpmVersion 完成。
func (m *RedhatMatcher) MatchInventory(ctx context.Context, inv *inventory.Inventory) (res []vulndb.MatchedVuln, err error) {
	logger.InfoCtx(ctx, "redhat matcher start", "os_family", inv.OS.ID, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))

	for _, pkg := range inv.Packages {
		logger.DebugCtx(ctx, "matching redhat-like package", "name", pkg.Name, "version", pkg.Version)

		req := &vulndb.PackageKey{
			PackageName:    pkg.Name,
			PackageVersion: pkg.Version,
			OSFamily:       common.OSRedhat,
			OSVersion:      inv.OS.Version,
		}

		logger.DebugCtx(ctx, "query affected packages", "package_key", req)

		affectedPkgs, err := m.db.FindAffectedPackage(ctx, *req)
		if err != nil {
			logger.ErrorCtx(ctx, "find affected package failed", "err", err, "package_key", req)
			continue
		}

		logger.DebugCtx(ctx, "affected packages found", "count", len(affectedPkgs), "package", pkg.Name, "version", pkg.Version)

		for _, ap := range affectedPkgs {
			logger.DebugCtx(ctx, "checking vuln version constraint", "vuln_id", ap.VulnID, "constraint", ap.VersionConstraint)

			match, err := matchVersion(pkg.Version, ap.VersionConstraint, compareRpmVersion)
			if err != nil {
				logger.ErrorCtx(ctx, "match version failed", "vuln_id", ap.VulnID, "err", err, "pkg_version", pkg.Version, "constraint", ap.VersionConstraint)
				continue
			}
			if !match {
				logger.DebugCtx(ctx, "package version not affected", "vuln_id", ap.VulnID, "pkg_version", pkg.Version, "constraint", ap.VersionConstraint)
				continue
			}

			vuln, err := m.db.FindVulnByID(ctx, ap.VulnID)
			if err != nil {
				logger.ErrorCtx(ctx, "get vuln info failed", "vuln_id", ap.VulnID, "err", err)
				continue
			}

			logger.DebugCtx(ctx, "vulnerability matched", "vuln_id", ap.VulnID, "pkg_name", pkg.Name, "pkg_version", pkg.Version, "constraint", ap.VersionConstraint)

			res = append(res, vulndb.MatchedVuln{
				Vulnerability:   *vuln,
				AffectedPackage: ap,
			})
		}
	}

	logger.DebugCtx(ctx, "redhat matcher done", "matched_vuln_count", len(res))

	return res, nil
}

// compareRpmVersion 实现 RPM 风格的版本比较语义，支持 "epoch:version-release"。
//
// 规则概要：
//   - 版本格式： [epoch:]version[-release]
//   - 比较顺序：epoch -> version -> release
//   - 每个字段内部按 "数字/非数字" 片段交替比较：
//   - 数字片段：按数值大小比较（忽略前导零）；
//   - 非数字片段：按 ASCII 顺序比较，其中 "~" 特殊，视为最小。
//
// 本实现参考 rpm 的 vercmp 行为，并简化为与 Debian compareDebVersion 类似的写法。
func compareRpmVersion(a, b string) int {
	if a == b {
		return 0
	}

	parse := func(v string) (epoch int, ver, rel string) {
		// epoch
		if idx := strings.IndexRune(v, ':'); idx != -1 {
			epochStr := v[:idx]
			v = v[idx+1:]
			if epochStr != "" {
				var e int
				for _, r := range epochStr {
					if r < '0' || r > '9' {
						e = 0
						break
					}
					e = e*10 + int(r-'0')
				}
				epoch = e
			}
		}

		// release：最后一个 '-' 之后
		if idx := strings.LastIndex(v, "-"); idx != -1 {
			ver = v[:idx]
			rel = v[idx+1:]
		} else {
			ver = v
			rel = ""
		}
		return
	}

	fieldCmp := func(x, y string) int {
		i, j := 0, 0

		if x == y {
			return 0
		}

		for i < len(x) || j < len(y) {
			// 1) 处理非数字段（包含 '~'）
			for (i < len(x) && (x[i] < '0' || x[i] > '9')) || (j < len(y) && (y[j] < '0' || y[j] > '9')) {
				cx := byte(0)
				cy := byte(0)
				if i < len(x) {
					cx = x[i]
				}
				if j < len(y) {
					cy = y[j]
				}

				// '~' 最小
				if cx == '~' || cy == '~' {
					if cx != '~' {
						return 1
					}
					if cy != '~' {
						return -1
					}
					i++
					j++
					continue
				}

				if cx == 0 && cy == 0 {
					break
				}
				if cx == 0 {
					return -1
				}
				if cy == 0 {
					return 1
				}

				if cx != cy {
					if cx < cy {
						return -1
					}
					return 1
				}
				i++
				j++
			}

			// 2) 处理数字段
			for i < len(x) && x[i] == '0' {
				i++
			}
			for j < len(y) && y[j] == '0' {
				j++
			}

			lenI, lenJ := 0, 0
			for i+lenI < len(x) && x[i+lenI] >= '0' && x[i+lenI] <= '9' {
				lenI++
			}
			for j+lenJ < len(y) && y[j+lenJ] >= '0' && y[j+lenJ] <= '9' {
				lenJ++
			}

			if lenI > 0 || lenJ > 0 {
				if lenI != lenJ {
					if lenI < lenJ {
						return -1
					}
					return 1
				}
				for k := 0; k < lenI; k++ {
					cx := x[i+k]
					cy := y[j+k]
					if cx != cy {
						if cx < cy {
							return -1
						}
						return 1
					}
				}
				i += lenI
				j += lenJ
				continue
			}

			if i >= len(x) && j >= len(y) {
				break
			}
		}

		return 0
	}

	e1, v1, r1 := parse(a)
	e2, v2, r2 := parse(b)

	if e1 != e2 {
		if e1 < e2 {
			return -1
		}
		return 1
	}

	if c := fieldCmp(v1, v2); c != 0 {
		return c
	}

	return fieldCmp(r1, r2)
}
