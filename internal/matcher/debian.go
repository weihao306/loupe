package matcher

import (
	"context"
	"strings"

	"loupe/internal/inventory"
	"loupe/internal/logger"
	"loupe/internal/vulndb"
)

// DebianMatcher 负责基于 vulndb 中的 Debian 数据对清单进行漏洞匹配。
//
// 注意：Debian 的版本比较语义与 Alpine/apk 不同，这里在本文件中实现
// 严格按 dpkg 规则的版本比较逻辑。
type DebianMatcher struct {
	db *vulndb.DB
}

func NewDebianMatcher(db *vulndb.DB) *DebianMatcher {
	return &DebianMatcher{db: db}
}

func (m *DebianMatcher) MatchInventory(ctx context.Context, inv *inventory.Inventory) (res []vulndb.MatchedVuln, err error) {
	logger.InfoCtx(ctx, "debian matcher start", "os_family", inv.OS.ID, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))

	for _, pkg := range inv.Packages {
		logger.DebugCtx(ctx, "matching debian package", "name", pkg.Name, "version", pkg.Version)

		req := &vulndb.PackageKey{
			PackageName:    pkg.Name,
			PackageVersion: pkg.Version,
			OSFamily:       inv.OS.ID,
			OSVersion:      inv.OS.Version,
		}

		logger.DebugCtx(ctx, "query affected packages", "package_key", req)

		affectedPkgs, err := m.db.FindAffectedPackage(ctx, *req)
		if err != nil {
			logger.ErrorCtx(ctx, "find affected package failed", "err", err, "package_key", req)
			continue
		}

		logger.DebugCtx(ctx, "affected packages found", "count", len(affectedPkgs), "package", pkg.Name, "version", pkg.Version)

		for i, ap := range affectedPkgs {
			logger.DebugCtx(ctx, "checking vuln version constraint", "index", i, "vuln_id", ap.VulnID, "constraint", ap.VersionConstraint, "fixed_version", ap.FixedVersion)

			match, err := matchVersion(pkg.Version, ap.VersionConstraint, compareDebVersion)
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

			logger.DebugCtx(ctx, "vulnerability matched", "vuln_id", ap.VulnID, "pkg_name", pkg.Name, "pkg_version", pkg.Version, "constraint", ap.VersionConstraint, "fixed_version", ap.FixedVersion)

			res = append(res, vulndb.MatchedVuln{
				Vulnerability:   *vuln,
				AffectedPackage: ap,
			})
		}
	}

	logger.DebugCtx(ctx, "debian matcher done", "matched_vuln_count", len(res))

	return res, nil
}

// compareDebVersion 实现 Debian/dpkg 版本排序语义。
// 参考 Debian Policy 及 dpkg 源码中对版本的处理：
//
//	epoch:upstream-revision
//
// 并支持 '~' 的特殊排序规则。
func compareDebVersion(a, b string) int {
	parse := func(v string) (epoch int, upstream, revision string) {
		// 解析 epoch（可选）
		if idx := strings.IndexRune(v, ':'); idx != -1 {
			epochStr := v[:idx]
			v = v[idx+1:]
			if epochStr != "" {
				// epoch 非法时按 0 处理即可，避免因为解析错误直接 panic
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

		// 解析 debian revision（可选），取最后一个 '-' 之后的部分
		if idx := strings.LastIndex(v, "-"); idx != -1 {
			upstream = v[:idx]
			revision = v[idx+1:]
		} else {
			upstream = v
			revision = ""
		}
		return
	}

	vercmp := func(x, y string) int {
		i, j := 0, 0
		for i < len(x) || j < len(y) {
			// 处理非数字段，特别是 '~'
			var cx, cy byte
			for {
				if i < len(x) {
					cx = x[i]
				} else {
					cx = 0
				}
				if j < len(y) {
					cy = y[j]
				} else {
					cy = 0
				}

				// 都是数字则退出该阶段
				if (cx >= '0' && cx <= '9') || (cy >= '0' && cy <= '9') {
					break
				}

				// 处理 '~'：在 deb 语义中，"~" 比任何东西都小，甚至比空串还小
				if cx == '~' || cy == '~' {
					if cx != '~' {
						return 1
					}
					if cy != '~' {
						return -1
					}
					// 两边都是 '~'，跳过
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

				// 其他非数字按 ASCII 比较
				if cx != cy {
					if cx < cy {
						return -1
					}
					return 1
				}
				i++
				j++
			}

			// 跳过前导 0 的数字段
			startI, startJ := i, j
			for i < len(x) && x[i] == '0' {
				i++
			}
			for j < len(y) && y[j] == '0' {
				j++
			}

			// 统计有效数字长度
			lenI, lenJ := 0, 0
			for i+lenI < len(x) && x[i+lenI] >= '0' && x[i+lenI] <= '9' {
				lenI++
			}
			for j+lenJ < len(y) && y[j+lenJ] >= '0' && y[j+lenJ] <= '9' {
				lenJ++
			}

			if lenI != lenJ {
				if lenI < lenJ {
					return -1
				}
				return 1
			}

			// 长度相同则按字典序比较数字串
			for k := 0; k < lenI; k++ {
				cx = x[i+k]
				cy = y[j+k]
				if cx != cy {
					if cx < cy {
						return -1
					}
					return 1
				}
			}

			// 如果都是没有数字段，则回到外层循环继续处理下一个片段
			if lenI == 0 && lenJ == 0 {
				// 回滚到之前的位置，避免跳过非数字
				i = startI
				j = startJ
			}

			i += lenI
			j += lenJ
		}
		return 0
	}

	e1, u1, r1 := parse(a)
	e2, u2, r2 := parse(b)

	// 比较 epoch
	if e1 != e2 {
		if e1 < e2 {
			return -1
		}
		return 1
	}

	// 比较 upstream
	if c := vercmp(u1, u2); c != 0 {
		return c
	}

	// 比较 revision
	return vercmp(r1, r2)
}
