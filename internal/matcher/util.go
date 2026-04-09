package matcher

import (
	"fmt"
	"strings"
)

// matchVersion 判断 pkgVersion 是否满足 constraint 表达式。
// constraint 支持以下形式：
//   - 空字符串：认为所有版本都受影响
//   - 单个比较："<1.2.3", "<=1.2.3", ">1.0", ">=0.9", "=1.4"
//   - 多个比较逗号分隔："<1.2.3,>=1.0"
//   - 直接等号（无比较符）:"1.2.3" 等价于 "=1.2.3"
//
// 具体的版本大小比较由 compareFunc 决定，Alpine/Debian 分别在各自 matcher 中提供实现。
func matchVersion(pkgVersion, constraint string, compareFunc func(v1, v2 string) int) (bool, error) {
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

		c := compareFunc(pkgVersion, check)
		satisfied := false
		switch op {
		case "<":
			satisfied = c < 0
		case "<=":
			satisfied = c <= 0
		case ">":
			satisfied = c > 0
		case ">=":
			satisfied = c >= 0
		case "=":
			satisfied = c == 0
		default:
			return false, fmt.Errorf("unknown operator: %s", op)
		}

		if !satisfied {
			return false, nil
		}
	}

	return true, nil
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
