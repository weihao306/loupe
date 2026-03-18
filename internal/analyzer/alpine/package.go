package alpine

import (
	"bufio"
	"fmt"
	"loupe/internal/analyzer"
	"strings"
)

type PackageAnalyzer struct {
	OS AlpineAnalyzer
}

func NewPackageAnalyzer(a *AlpineAnalyzer) (*PackageAnalyzer, error) {
	return &PackageAnalyzer{
		OS: *a,
	}, nil
}

func (p *PackageAnalyzer) Analyze() (*analyzer.PackageResult, error) {
	if exist, err := p.OS.FS.Exists("/lib/apk/db/installed"); !exist || err != nil {
		return nil, fmt.Errorf("/lib/apk/db/installed not exist,  %w", err)
	}
	or, err := p.OS.FS.Open("/lib/apk/db/installed")
	if err != nil {
		return nil, fmt.Errorf("/lib/apk/db/installed open failed, %w", err)
	}
	defer or.Close()
	var packages []analyzer.PackageInfo
	var currentPkg *analyzer.PackageInfo
	scanner := bufio.NewScanner(or)
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		// 空行表示一个包的结束
		if line == "" {
			if currentPkg != nil {
				packages = append(packages, *currentPkg)
				currentPkg = nil
			}
			continue
		}
		// 跳过注释行
		if strings.HasPrefix(line, "#") {
			continue
		}
		// 解析键值对
		idx := strings.Index(line, ":")
		if idx == -1 {
			// 有些字段可能没有值
			continue
		}
		key := line[:idx]
		value := strings.TrimSpace(line[idx+1:])
		// 如果当前没有包记录，创建一个新的
		if currentPkg == nil {
			currentPkg = &analyzer.PackageInfo{}
		}

		switch key {
		case "P":
			currentPkg.Name = value
		case "V":
			currentPkg.Version = value
		case "A":
			currentPkg.Arch = value
		case "o":
			currentPkg.Origin = value
		default:
		}
	}
	// 处理最后一个包（如果文件不以空行结束）
	if currentPkg != nil {
		packages = append(packages, *currentPkg)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read line error: %v", err)
	}
	return &analyzer.PackageResult{
		Packages: packages,
	}, nil
}
