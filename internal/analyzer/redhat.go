package analyzer

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"loupe/internal/extract"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// redhatLikeConfig 定义 RedHat 系列发行版解析配置。
// RPM 数据库通常位于 /var/lib/rpm/ 目录下：
//   - 旧版：/var/lib/rpm/Packages (Berkeley DB)
//   - 新版：/var/lib/rpm/Packages.db (SQLite)
//
// 这里允许同时配置两个候选路径，由代码按优先顺序查找。
type redhatLikeConfig struct {
	// DBDir 是 rpmdb 所在目录，一般为 /var/lib/rpm
	DBDir string

	// CandidateFiles 是 rpmdb 的候选文件名，按顺序尝试。
	// 典型为: []string{"Packages.db", "Packages"}
	CandidateFiles []string
}

// rpmAnalyzer 基于 RPM DB 的通用 RedHat-like 解析逻辑。
// 具体发行版可以通过配置进行轻量封装复用。
type rpmAnalyzer struct {
	fs     extract.FSView
	config redhatLikeConfig
}

func newRPMAnalyzer(fs extract.FSView, cfg redhatLikeConfig) *rpmAnalyzer {
	// 提供一个合理的默认值，避免配置遗漏
	if len(cfg.CandidateFiles) == 0 {
		cfg.CandidateFiles = []string{"Packages.db", "Packages"}
	}
	if cfg.DBDir == "" {
		cfg.DBDir = "/var/lib/rpm"
	}
	return &rpmAnalyzer{fs: fs, config: cfg}
}

// Analyze 通过读取 RPM DB 中的包元数据，构造 PackageResult。
// 使用 github.com/knqyf263/go-rpmdb 统一处理 BDB / SQLite 格式。
func (a *rpmAnalyzer) Analyze() (*PackageResult, error) {
	// 1. 在 FSView 中定位 rpmdb 文件
	pathInFS, err := a.locateDBInFS()
	if err != nil {
		// 与其他 analyzer 保持一致：返回空列表 + 错误
		return &PackageResult{Packages: []PackageInfo{}}, err
	}

	// 2. 将 FSView 中的 rpmdb 拷贝到本地临时目录，供 go-rpmdb 打开
	localPath, cleanup, err := a.copyDBToLocalTemp(pathInFS)
	if err != nil {
		return &PackageResult{Packages: []PackageInfo{}}, fmt.Errorf("copy rpmdb to temp failed: %w", err)
	}
	defer cleanup()

	// 3. 使用 go-rpmdb 打开 rpmdb
	db, err := rpmdb.Open(localPath)
	if err != nil {
		return &PackageResult{Packages: []PackageInfo{}}, fmt.Errorf("open rpmdb %s failed: %w", localPath, err)
	}
	defer db.Close()

	pkgs, err := db.ListPackages()
	if err != nil {
		return &PackageResult{Packages: []PackageInfo{}}, fmt.Errorf("list rpm packages from %s failed: %w", localPath, err)
	}

	result := &PackageResult{
		Packages: make([]PackageInfo, 0, len(pkgs)),
	}

	for _, p := range pkgs {
		// go-rpmdb 的 Package 通常包含 Name、Epoch、Version、Release、Arch 等字段
		// 这里将 Epoch:Version-Release 组合为 Version 字段，方便后续版本比较。
		ver := p.Version
		if p.Release != "" {
			ver = fmt.Sprintf("%s-%s", ver, p.Release)
		}
		if p.Epoch != nil {
			ver = fmt.Sprintf("%d:%s", *p.Epoch, ver)
		}

		result.Packages = append(result.Packages, PackageInfo{
			Name:    p.Name,
			Version: ver,
			Arch:    p.Arch,
			Origin:  p.Vendor,
		})
	}

	return result, nil
}

// locateDBInFS 在 FSView 中查找可用的 rpmdb 文件路径。
func (a *rpmAnalyzer) locateDBInFS() (string, error) {
	for _, name := range a.config.CandidateFiles {
		path := filepath.Join(a.config.DBDir, name)
		exist, err := a.fs.Exists(path)
		if err != nil {
			return "", fmt.Errorf("check %s existence failed: %w", path, err)
		}
		if exist {
			return path, nil
		}
	}
	return "", fmt.Errorf("rpmdb not found under %s (candidates: %v)", a.config.DBDir, a.config.CandidateFiles)
}

// copyDBToLocalTemp 从 FSView 中读取 rpmdb 文件，拷贝到本地临时目录。
// 返回本地路径与清理函数。
func (a *rpmAnalyzer) copyDBToLocalTemp(path string) (string, func(), error) {
	r, err := a.fs.Open(path)
	if err != nil {
		return "", func() {}, fmt.Errorf("open %s from fsview failed: %w", path, err)
	}
	defer r.Close()

	tmpDir, err := os.MkdirTemp("", "loupe-rpmdb-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("create temp dir for rpmdb failed: %w", err)
	}

	localPath := filepath.Join(tmpDir, filepath.Base(path))
	f, err := os.Create(localPath)
	if err != nil {
		os.RemoveAll(tmpDir)
		return "", func() {}, fmt.Errorf("create local rpmdb file %s failed: %w", localPath, err)
	}

	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		os.RemoveAll(tmpDir)
		return "", func() {}, fmt.Errorf("copy rpmdb data to %s failed: %w", localPath, err)
	}
	if err := f.Close(); err != nil {
		os.RemoveAll(tmpDir)
		return "", func() {}, fmt.Errorf("close local rpmdb file %s failed: %w", localPath, err)
	}

	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	return localPath, cleanup, nil
}

// RedHatAnalyzer 针对 Red Hat Enterprise Linux 等发行版的具体封装。
// 默认从 /var/lib/rpm 下查找 Packages.db / Packages。
type RedHatAnalyzer struct {
	*rpmAnalyzer
}

// NewRedHatAnalyzer 创建一个基于默认配置的 RedHat 分析器。
func NewRedHatAnalyzer(fs extract.FSView) (*RedHatAnalyzer, error) {
	cfg := redhatLikeConfig{
		DBDir:          "/var/lib/rpm",
		CandidateFiles: []string{"Packages.db", "Packages"},
	}
	return &RedHatAnalyzer{
		rpmAnalyzer: newRPMAnalyzer(fs, cfg),
	}, nil
}
