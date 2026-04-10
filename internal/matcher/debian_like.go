package matcher

import (
	"context"
	"strings"

	"loupe/internal/inventory"
	"loupe/internal/logger"
	"loupe/internal/vulndb"
)

// DebMatcher 负责基于 vulndb 中的 Debian/Ubuntu 及其他基于 dpkg 的发行版数据
// 对清单进行漏洞匹配。
//
// 注意：Debian 的版本比较语义与 Alpine/apk 不同，这里在本文件中实现
// 严格按 dpkg 规则的版本比较逻辑，并通过 DebMatcher 统一复用。
type DebMatcher struct {
	db *vulndb.DB
}

func NewDebMatcher(db *vulndb.DB) *DebMatcher {
	return &DebMatcher{db: db}
}

func (m *DebMatcher) MatchInventory(ctx context.Context, inv *inventory.Inventory) (res []vulndb.MatchedVuln, err error) {
	logger.InfoCtx(ctx, "deb matcher start", "os_family", inv.OS.ID, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))

	for _, pkg := range inv.Packages {
		logger.DebugCtx(ctx, "matching deb package", "name", pkg.Name, "version", pkg.Version)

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

			logger.DebugCtx(ctx, "match version begin", "pkg_version", pkg.Version, "constraint", ap.VersionConstraint)
			match, err := matchVersion(pkg.Version, ap.VersionConstraint, compareDebVersion)
			logger.DebugCtx(ctx, "match version end", "pkg_version", pkg.Version, "constraint", ap.VersionConstraint, "match", match, "err", err)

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

	logger.DebugCtx(ctx, "deb matcher done", "matched_vuln_count", len(res))

	return res, nil
}

// Debian version comparison implementing dpkg semantics.
//
// 规则概要：
//   - 版本格式： [epoch:]upstream[-debian_revision]
//   - 比较顺序：epoch -> upstream -> debian_revision
//   - 每一部分再被拆成一串 "非数字片段" 和 "数字片段" 交替组成的 token：
//   - 非数字片段按特殊规则逐字符比较：
//     '~' 最小，小于空串和任何字符；
//     其他字符按 ASCII 顺序比较；
//   - 数字片段忽略前导 0 后按数值大小比较；
//   - 当一侧耗尽而另一侧还有内容时，规则是：
//   - 剩余的是数字片段：未耗尽的一侧更大；
//   - 剩余的是非数字片段：继续按非数字比较规则。
//
// 本实现参考 dpkg 的 vercmp 算法，按 token 序列处理，避免指针回滚导致的死循环。
func compareDebVersion(a, b string) int {
	// 完全相等直接返回，避免后面解析开销
	if a == b {
		return 0
	}

	parse := func(v string) (epoch int, upstream, revision string) {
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

		// debian revision：最后一个 '-' 之后
		if idx := strings.LastIndex(v, "-"); idx != -1 {
			upstream = v[:idx]
			revision = v[idx+1:]
		} else {
			upstream = v
			revision = ""
		}
		return
	}

	// 比较一个字段（upstream 或 revision）
	fieldCmp := func(x, y string) int {
		i, j := 0, 0

		// 如果完全相等，直接返回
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

				// '~' 特殊处理
				if cx == '~' || cy == '~' {
					if cx != '~' {
						return 1
					}
					if cy != '~' {
						return -1
					}
					// 两边都是 '~'，继续下一个字符
					i++
					j++
					continue
				}

				// 一边结束，另一边还有非数字字符
				if cx == 0 && cy == 0 {
					break
				}
				if cx == 0 {
					// x 结束，y 还有非数字
					return -1
				}
				if cy == 0 {
					return 1
				}

				// 其他非数字按 ASCII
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
			// 跳过前导 0
			for i < len(x) && x[i] == '0' {
				i++
			}
			for j < len(y) && y[j] == '0' {
				j++
			}

			// 统计数字长度
			lenI, lenJ := 0, 0
			for i+lenI < len(x) && x[i+lenI] >= '0' && x[i+lenI] <= '9' {
				lenI++
			}
			for j+lenJ < len(y) && y[j+lenJ] >= '0' && y[j+lenJ] <= '9' {
				lenJ++
			}

			if lenI > 0 || lenJ > 0 {
				// 两边都有数字，按位数与字典序比较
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

			// 如果没有数字段可比较，循环会回到非数字处理部分；
			// 此时若两边都到结尾，则退出
			if i >= len(x) && j >= len(y) {
				break
			}
		}

		return 0
	}

	e1, u1, r1 := parse(a)
	e2, u2, r2 := parse(b)

	// 1) 比较 epoch
	if e1 != e2 {
		if e1 < e2 {
			return -1
		}
		return 1
	}

	// 2) upstream 比较
	if c := fieldCmp(u1, u2); c != 0 {
		return c
	}

	// 3) debian revision 比较
	return fieldCmp(r1, r2)
}
