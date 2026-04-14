package analyzer

import (
	"bufio"
	"fmt"
	"io"
	"loupe/common"
	"loupe/internal/extract"
	"strings"
)

type PackageAnalyzer interface {
	Analyze() (*PackageResult, error)
}

func NewAnalyzerFactory(osInfo *OSResult, fs extract.FSView) (PackageAnalyzer, error) {
	switch osInfo.ID {
	case common.OSAlpine:
		analyzer, err := NewAlpineAnalyzer(fs)
		if err != nil {
			return nil, fmt.Errorf("failed to create alpine analyzer: %w", err)
		}
		return analyzer, nil
	case common.OSDebian:
		analyzer, err := NewDebianAnalyzer(fs)
		if err != nil {
			return nil, fmt.Errorf("failed to create debian analyzer: %w", err)
		}
		return analyzer, nil
	case common.OSUbuntu:
		analyzer, err := NewUbuntuAnalyzer(fs)
		if err != nil {
			return nil, fmt.Errorf("failed to create ubuntu analyzer: %w", err)
		}
		return analyzer, nil
	case common.OSRedhat, common.OSCentOS, common.OSRocky, common.OSAlma:
		analyzer, err := NewRedHatAnalyzer(fs)
		if err != nil {
			return nil, fmt.Errorf("failed to create redhat analyzer: %w", err)
		}
		return analyzer, nil
	default:
		return nil, fmt.Errorf("unsupported os family: %v", osInfo.ID)
	}
}

func DetectOS(fs extract.FSView) (*OSResult, error) {
	if exist, err := fs.Exists("/etc/os-release"); !exist || err != nil {
		return nil, fmt.Errorf("/etc/os-release does not exist, %w", err)
	}
	or, err := fs.Open("/etc/os-release")
	if err != nil {
		return nil, fmt.Errorf("open /etc/os-release failed: %w", err)
	}
	osInfo, err := parseOSRelease(or)
	if err != nil {
		return nil, fmt.Errorf("parse os-release failed: %w", err)
	}
	return &OSResult{
		Name:      osInfo["NAME"],
		ID:        osInfo["ID"],
		VersionID: osInfo["VERSION_ID"],
		Pretty:    osInfo["PRETTY_NAME"],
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
