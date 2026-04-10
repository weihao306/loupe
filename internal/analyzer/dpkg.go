package analyzer

import (
	"bufio"
	"fmt"
	"strings"

	"loupe/internal/extract"
)

// dpkgConfig 定义了基于 dpkg status 的 Debian-like 发行版解析配置。
// 不同发行版如果路径或字段名有细微差异，可以通过该配置进行适配。
type dpkgConfig struct {
	// StatusPath 指向 dpkg 安装数据库，一般为 /var/lib/dpkg/status。
	StatusPath string

	// 字段名列表，用来匹配不同发行版可能存在的别名，例如 "Package" / "Name"。
	KeyPackage      []string
	KeyVersion      []string
	KeyArchitecture []string
	KeySource       []string
}

// dpkgAnalyzer 实现了通用的 Debian-like dpkg status 解析逻辑，
// 具体发行版（Debian/Ubuntu/...）通过配置来复用该实现。
type dpkgAnalyzer struct {
	fs     extract.FSView
	config dpkgConfig
}

func newDpkgAnalyzer(fs extract.FSView, cfg dpkgConfig) *dpkgAnalyzer {
	return &dpkgAnalyzer{fs: fs, config: cfg}
}

func (a *dpkgAnalyzer) Analyze() (*PackageResult, error) {
	statusPath := a.config.StatusPath

	// 1. 检查文件是否存在
	exist, err := a.fs.Exists(statusPath)
	if err != nil {
		return nil, fmt.Errorf("check %s existence failed: %w", statusPath, err)
	}
	if !exist {
		return &PackageResult{Packages: []PackageInfo{}}, fmt.Errorf("%s not exist", statusPath)
	}

	// 2. 打开文件并逐行扫描
	f, err := a.fs.Open(statusPath)
	if err != nil {
		return nil, fmt.Errorf("open %s failed: %w", statusPath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Debian/Ubuntu 的 status 行理论上可能比较长，这里将默认 buf 扩大一些，避免极端情况下扫描失败。
	buf := make([]byte, 0, 1024*64)
	scanner.Buffer(buf, 1024*1024) // 最大 1MB 一行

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

	isKeyIn := func(key string, candidates []string) bool {
		key = strings.ToLower(key)
		for _, c := range candidates {
			if key == c {
				return true
			}
		}
		return false
	}

	for scanner.Scan() {
		line := scanner.Text()

		// 空行：一个段结束
		if strings.TrimSpace(line) == "" {
			flushCurrent()
			continue
		}

		// 续行（以空格或 tab 开头），当前不关心多行字段内容，直接忽略
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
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

		switch {
		case isKeyIn(key, a.config.KeyPackage):
			currentPkg.Name = value
		case isKeyIn(key, a.config.KeyVersion):
			currentPkg.Version = value
		case isKeyIn(key, a.config.KeyArchitecture):
			currentPkg.Arch = value
		case isKeyIn(key, a.config.KeySource):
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

type DebianAnalyzer struct {
	*dpkgAnalyzer
}

func NewDebianAnalyzer(fs extract.FSView) (*DebianAnalyzer, error) {
	cfg := dpkgConfig{
		StatusPath:      "/var/lib/dpkg/status",
		KeyPackage:      []string{"package"},
		KeyVersion:      []string{"version"},
		KeyArchitecture: []string{"architecture"},
		KeySource:       []string{"source"},
	}
	return &DebianAnalyzer{
		dpkgAnalyzer: newDpkgAnalyzer(fs, cfg),
	}, nil
}

type UbuntuAnalyzer struct {
	*dpkgAnalyzer
}

func NewUbuntuAnalyzer(fs extract.FSView) (*UbuntuAnalyzer, error) {
	cfg := dpkgConfig{
		StatusPath:      "/var/lib/dpkg/status",
		KeyPackage:      []string{"package"},
		KeyVersion:      []string{"version"},
		KeyArchitecture: []string{"architecture"},
		KeySource:       []string{"source"},
	}
	return &UbuntuAnalyzer{
		dpkgAnalyzer: newDpkgAnalyzer(fs, cfg),
	}, nil
}
