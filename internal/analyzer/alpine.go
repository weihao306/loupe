package analyzer

import (
	"bufio"
	"fmt"

	"loupe/internal/extract"
	"strings"
)

type AlpineAnalyzer struct {
	fs extract.FSView
}

func NewAlpineAnalyzer(fs extract.FSView) (*AlpineAnalyzer, error) {
	return &AlpineAnalyzer{
		fs: fs,
	}, nil
}

func (p *AlpineAnalyzer) Analyze() (*PackageResult, error) {
	if exist, err := p.fs.Exists("/lib/apk/db/installed"); !exist || err != nil {
		return nil, fmt.Errorf("/lib/apk/db/installed not exist,  %w", err)
	}
	or, err := p.fs.Open("/lib/apk/db/installed")
	if err != nil {
		return nil, fmt.Errorf("/lib/apk/db/installed open failed, %w", err)
	}
	defer or.Close()
	var packages []PackageInfo
	var currentPkg *PackageInfo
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
			currentPkg = &PackageInfo{}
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
	return &PackageResult{
		Packages: packages,
	}, nil
}
