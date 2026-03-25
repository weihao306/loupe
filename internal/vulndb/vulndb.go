package vulndb

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type DB struct {
	orm *gorm.DB
}

// Open 打开/新建sqlite
func Open(dbPath string, options string) (*DB, error) {
	dsn := fmt.Sprintf("file:%s", dbPath)
	if options != "" {
		dsn = fmt.Sprintf("%s?%s", dsn, options)
	}

	orm, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("open sqlite error: %w", err)
	}

	return &DB{orm: orm}, nil
}

// Migrate 更新sqlite表结构
func (db *DB) Migrate(ctx context.Context) error {
	if err := db.orm.WithContext(ctx).AutoMigrate(&Vulnerability{}, &AffectedPackage{}); err != nil {
		return fmt.Errorf("failed to migrate vulndb tables: %w", err)
	}
	return nil
}

// FindVulnsForPackage 查找包对应的漏洞
func (db *DB) FindVulnsForPackage(ctx context.Context, pkg PackageKey) ([]MatchedVuln, error) {
	if pkg.PackageName == "" {
		return nil, fmt.Errorf("package name is required")
	}

	var affected []AffectedPackage
	query := db.orm.WithContext(ctx).Where("package_name = ?", pkg.PackageName)
	if pkg.OSFamily != "" {
		query = query.Where("os_family = ?", pkg.OSFamily)
	}
	if pkg.OSVersion != "" {
		query = query.Where("os_version = ?", pkg.OSVersion)
	}

	if err := query.Find(&affected).Error; err != nil {
		return nil, fmt.Errorf("query affected packages failed: %w", err)
	}

	var results []MatchedVuln
	for _, ap := range affected {
		match, err := matchVersion(pkg.PackageVersion, ap.VersionConstraint)
		if err != nil {
			return nil, fmt.Errorf("match version failed for vuln %s: %w", ap.VulnID, err)
		}
		if !match {
			continue
		}

		var vuln Vulnerability
		if err := db.orm.WithContext(ctx).Where("id = ?", ap.VulnID).First(&vuln).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				vuln = Vulnerability{ID: ap.VulnID}
			} else {
				return nil, fmt.Errorf("query vulnerability failed (id=%s): %w", ap.VulnID, err)
			}
		}

		results = append(results, MatchedVuln{Vulnerability: vuln, AffectedPackage: ap})
	}

	return results, nil
}

// matchVersion 判断 pkgVersion 是否满足 constraint 表达式。
// constraint 支持以下形式：
//   - 空字符串：认为所有版本都受影响
//   - 单个比较："<1.2.3", "<=1.2.3", ">1.0", ">=0.9", "=1.4"
//   - 多个比较逗号分隔："<1.2.3,>=1.0"
//   - 直接等号（无比较符）："1.2.3" 等价于 "=1.2.3"
//
// 版本比较基于 apk-like 拆分：以 '-' 将版本与 release 分离，再以 '.' 拆分数字并逐段比较。
func matchVersion(pkgVersion, constraint string) (bool, error) {
	if constraint == "" || constraint == "*" || constraint == "-" {
		return true, nil
	}

	checks := strings.Split(constraint, ",")
	for _, check := range checks {
		check = strings.TrimSpace(check)
		if check == "" {
			continue
		}

		var op string
		switch {
		case strings.HasPrefix(check, "<="):
			op = "<="
			check = strings.TrimPrefix(check, "<=")
		case strings.HasPrefix(check, "<"):
			op = "<"
			check = strings.TrimPrefix(check, "<")
		case strings.HasPrefix(check, ">="):
			op = ">="
			check = strings.TrimPrefix(check, ">=")
		case strings.HasPrefix(check, ">"):
			op = ">"
			check = strings.TrimPrefix(check, ">")
		case strings.HasPrefix(check, "="):
			op = "="
			check = strings.TrimPrefix(check, "=")
		default:
			op = "="
		}

		check = strings.TrimSpace(check)
		if check == "" {
			continue
		}

		cmp := compareApkVersion(pkgVersion, check)
		satisfied := false
		switch op {
		case "<":
			satisfied = cmp < 0
		case "<=":
			satisfied = cmp <= 0
		case ">":
			satisfied = cmp > 0
		case ">=":
			satisfied = cmp >= 0
		case "=":
			satisfied = cmp == 0
		default:
			return false, fmt.Errorf("unknown operator: %s", op)
		}

		if !satisfied {
			return false, nil
		}
	}

	return true, nil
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

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func compareNumericString(a, b string) int {
	trim := func(s string) string {
		for len(s) > 1 && s[0] == '0' {
			s = s[1:]
		}
		return s
	}
	a = trim(a)
	b = trim(b)
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a == b {
		return 0
	}
	if a < b {
		return -1
	}
	return 1
}
