package alpine

import (
	"bufio"
	"fmt"
	"io"
	"loupe/common"
	"loupe/internal/analyzer"
	"loupe/internal/extract"
	"strings"
)

type AlpineAnalyzer struct {
	FS extract.FSView
}

func NewAlpineAnalyzer(fs extract.FSView) (*AlpineAnalyzer, error) {
	return &AlpineAnalyzer{
		FS: fs,
	}, nil
}

func (a *AlpineAnalyzer) Detect() (*analyzer.OSResult, error) {
	if exist, err := a.FS.Exists("/etc/os-release"); !exist || err != nil {
		return nil, fmt.Errorf("/etc/os-release is not exist, %w", err)
	}
	or, err := a.FS.Open("/etc/os-release")
	if err != nil {
		return nil, fmt.Errorf("open /etc/os-release failed: %w", err)
	}
	osInfo, err := parseOSRelease(or)
	if err != nil {
		return nil, fmt.Errorf("parse os-release failed: %w", err)
	}
	return &analyzer.OSResult{
		Name:      osInfo["NAME"],
		ID:        osInfo["ID"],
		VersionID: osInfo["VERSION_ID"],
		Pretty:    osInfo["PRETTY_NAME"],
		Family:    common.OSAlpine,
	}, nil
}

// 解析/etc/os-release
func parseOSRelease(or io.ReadCloser) (map[string]string, error) {
	defer or.Close()
	info := make(map[string]string)
	scanner := bufio.NewScanner(or)
	for scanner.Scan() {
		line := scanner.Text()
		if err := parseOSReleaseLine(line, info); err != nil {
			return nil, err
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read line error: %v", err)
	}
	return info, nil
}

// 解析单行
func parseOSReleaseLine(line string, info map[string]string) error {
	line = strings.TrimSpace(line)

	// 跳过空行和注释
	if line == "" || line[0] == '#' {
		return nil
	}

	// 分割键值
	idx := strings.Index(line, "=")
	if idx == -1 {
		return fmt.Errorf("无效的行格式: %s", line)
	}

	key := line[:idx]
	value := line[idx+1:]

	// 去除可能的引号
	value = strings.Trim(value, `"'`)

	info[key] = value
	return nil
}
