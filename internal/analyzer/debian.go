package analyzer

import (
	"bufio"
	"fmt"
	"loupe/internal/extract"
	"strings"
)

type DebianAnalyzer struct {
	fs extract.FSView
}

func NewDebianAnalyzer(fs extract.FSView) (*DebianAnalyzer, error) {
	return &DebianAnalyzer{fs: fs}, nil
}

// Analyze 解析 Debian dpkg 安装数据库，路径通常为 /var/lib/dpkg/status。
//
// 解析规则（简化版）：
//   - 文件由若干个“段”组成，每个段表示一个包，段之间以空行分隔；
//   - 段内是若干 "Key: Value" 行，后续以空格开头的行为上一行的续行（多行字段）；
//   - 这里只关心 Name / Package、Version、Architecture 三个字段，忽略其余字段；
//   - 如果缺少包名或版本，则跳过该段；
//   - 返回结果中仅包含成功解析的包列表。
func (d *DebianAnalyzer) Analyze() (*PackageResult, error) {
	// Debian dpkg status 默认路径
	const statusPath = "/var/lib/dpkg/status"

	// 1. 检查文件是否存在
	exist, err := d.fs.Exists(statusPath)
	if err != nil {
		return nil, fmt.Errorf("check %s existence failed: %w", statusPath, err)
	}
	if !exist {
		return &PackageResult{Packages: []PackageInfo{}}, fmt.Errorf("%s not exist", statusPath)
	}

	// 2. 打开文件并逐行扫描
	f, err := d.fs.Open(statusPath)
	if err != nil {
		return nil, fmt.Errorf("open %s failed: %w", statusPath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Debian status 行理论上可能比较长，这里将默认 buf 扩大一些，避免极端情况下扫描失败。
	buf := make([]byte, 0, 1024*64)
	scanner.Buffer(buf, 1024*1024) // 最大 1MB 一行，足够安全

	var (
		packages   []PackageInfo
		currentPkg *PackageInfo
	)

	flushCurrent := func() {
		if currentPkg == nil {
			return
		}
		// 至少需要包名与版本
		if currentPkg.Name != "" && currentPkg.Version != "" {
			packages = append(packages, *currentPkg)
		}
		currentPkg = nil
	}

	for scanner.Scan() {
		line := scanner.Text()

		// 空行：一个段结束
		if strings.TrimSpace(line) == "" {
			flushCurrent()
			continue
		}

		// 续行（以空格或 tab 开头），直接忽略，因为目前我们不关心多行字段内容
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			// 可选：如果后续需要 Description 等字段，可以在这里拼接。
			continue
		}

		// 解析 "Key: Value"
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])

		if currentPkg == nil {
			currentPkg = &PackageInfo{}
		}

		switch strings.ToLower(key) {
		case "package", "name":
			currentPkg.Name = value
		case "version":
			currentPkg.Version = value
		case "architecture":
			currentPkg.Arch = value
		case "source":
			currentPkg.Origin = value
		default:
			// 其它字段暂不处理
		}
	}

	// 文件末尾可能没有空行，记得 flush 最后一段
	flushCurrent()

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s line error: %w", statusPath, err)
	}

	return &PackageResult{Packages: packages}, nil
}
