package extract

import (
	"archive/tar"
	"fmt"
	"io"
	"loupe/internal/provider"
	"path"
	"path/filepath"
	"strings"
)

// TarFSView 基于 provider.ImageProvider 构建的合成 rootfs 视图。
type TarFSView struct {
	img   provider.ImageProvider
	files map[string]*fileEntry // key: 规范化后的绝对路径
	dirs  map[string]struct{}   // 目录集合
}

// NewTarFsView 从 ImageProvider 构建合成后的文件系统视图。
func NewTarFsView(img provider.ImageProvider) (*TarFSView, error) {
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("list layers: %w", err)
	}
	if len(layers) == 0 {
		return nil, fmt.Errorf("no layers in image")
	}

	v := &TarFSView{
		img:   img,
		files: make(map[string]*fileEntry),
		dirs:  make(map[string]struct{}),
	}

	// 按 layer 顺序从 base → top 应用
	for _, lm := range layers {
		if err := v.applyLayer(lm); err != nil {
			return nil, fmt.Errorf("apply layer %d: %w", lm.Index, err)
		}
	}

	// 确保根目录存在
	v.dirs["/"] = struct{}{}

	return v, nil
}

// applyLayer 遍历单个 layer tar，并更新内存视图。
func (v *TarFSView) applyLayer(lm provider.LayerMeta) error {
	rc, err := v.img.OpenLayer(lm)
	if err != nil {
		return fmt.Errorf("open layer: %w", err)
	}
	defer rc.Close()

	tr := tar.NewReader(rc)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}

		name := normalizeTarPath(hdr.Name)
		if name == "" {
			continue
		}

		// whiteout 处理（阶段 0 先实现核心部分）
		if isWhiteout(name) {
			v.handleWhiteout(name)
			continue
		}

		// 目录
		if hdr.FileInfo().IsDir() {
			v.addDir(name)
			continue
		}

		// 符号链接
		if hdr.Typeflag == tar.TypeSymlink {
			v.files[name] = &fileEntry{
				Path:       name,
				Mode:       ModeSymlink,
				Size:       hdr.Size,
				LayerIdx:   lm.Index,
				TarPath:    hdr.Name,
				LinkTarget: hdr.Linkname,
			}
			v.ensureParentDirs(name)
			continue
		}

		// 普通文件
		v.files[name] = &fileEntry{
			Path:     name,
			Mode:     ModeRegular,
			Size:     hdr.Size,
			LayerIdx: lm.Index,
			TarPath:  hdr.Name,
		}

		v.ensureParentDirs(name)
	}

	return nil
}

// normalizeTarPath 将 tar entry 的路径规范化为以 "/" 开头的绝对路径。
func normalizeTarPath(p string) string {
	p = filepath.ToSlash(p)
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "./")
	p = path.Clean(p)
	if p == "." {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func (v *TarFSView) addDir(p string) {
	v.dirs[p] = struct{}{}
}

// ensureParentDirs 确保路径的父目录在 dirs 中记录。
func (v *TarFSView) ensureParentDirs(p string) {
	dir := path.Dir(p)
	for dir != "/" && dir != "." {
		if _, ok := v.dirs[dir]; ok {
			break
		}
		v.dirs[dir] = struct{}{}
		dir = path.Dir(dir)
	}
	v.dirs["/"] = struct{}{}
}

// isWhiteout 判断路径是否为 whiteout 文件（基于文件名 .wh.*）。
func isWhiteout(p string) bool {
	base := path.Base(p)
	return strings.HasPrefix(base, ".wh.")
}

// handleWhiteout 处理 whiteout 语义（简化版，覆盖常见场景）。
func (v *TarFSView) handleWhiteout(p string) {
	base := path.Base(p)
	dir := path.Dir(p)

	// 目录 opaque whiteout：.wh..wh..opq
	if base == ".wh..wh..opq" {
		prefix := dir
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		for f := range v.files {
			if strings.HasPrefix(f, prefix) {
				delete(v.files, f)
			}
		}
		for d := range v.dirs {
			if strings.HasPrefix(d, prefix) && d != dir {
				delete(v.dirs, d)
			}
		}
		return
	}

	// 普通 whiteout: .wh.foo → 删除同目录下 foo
	target := path.Join(dir, strings.TrimPrefix(base, ".wh."))
	delete(v.files, target)
}

// Exists 判断路径是否存在。
func (v *TarFSView) Exists(p string) (bool, error) {
	p = normalizeTarPath(p)
	if _, ok := v.files[p]; ok {
		return true, nil
	}
	if _, ok := v.dirs[p]; ok {
		return true, nil
	}
	return false, nil
}

// Stat 返回文件或目录的元信息。
func (v *TarFSView) Stat(p string) (*File, error) {
	p = normalizeTarPath(p)
	if fe, ok := v.files[p]; ok {
		return &File{
			Path:       fe.Path,
			Mode:       fe.Mode,
			Size:       fe.Size,
			LinkTarget: fe.LinkTarget,
		}, nil
	}
	if _, ok := v.dirs[p]; ok {
		return &File{
			Path: p,
			Mode: ModeDir,
			Size: 0,
		}, nil
	}
	return nil, fmt.Errorf("file not found: %s", p)
}

// Open 打开最终视图中的文件，并返回其内容的 ReadCloser。
func (v *TarFSView) Open(p string) (io.ReadCloser, error) {
	p = normalizeTarPath(p)
	fe, ok := v.files[p]
	if !ok {
		return nil, fmt.Errorf("file not found: %s", p)
	}

	resolved, err := v.resolveFile(fe, 8)
	if err != nil {
		return nil, err
	}
	fe = resolved

	layers, err := v.img.Layers()
	if err != nil {
		return nil, fmt.Errorf("list layers: %w", err)
	}
	if fe.LayerIdx < 0 || fe.LayerIdx >= len(layers) {
		return nil, fmt.Errorf("invalid layer index %d", fe.LayerIdx)
	}
	lm := layers[fe.LayerIdx]

	rc, err := v.img.OpenLayer(lm)
	if err != nil {
		return nil, fmt.Errorf("open layer for file %s: %w", fe.Path, err)
	}

	tr := tar.NewReader(rc)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			rc.Close()
			return nil, fmt.Errorf("read layer tar entry: %w", err)
		}
		if hdr.Name == fe.TarPath {
			return newTarEntryReadCloser(rc, tr, hdr.Size), nil
		}
	}

	rc.Close()
	return nil, fmt.Errorf("file %s not found in layer tar", fe.Path)
}

// tarEntryReadCloser 将当前 tar entry 暴露为独立的 ReadCloser。
type tarEntryReadCloser struct {
	tar  *tar.Reader
	base io.ReadCloser
	left int64
}

func newTarEntryReadCloser(base io.ReadCloser, tr *tar.Reader, size int64) io.ReadCloser {
	return &tarEntryReadCloser{
		tar:  tr,
		base: base,
		left: size,
	}
}

func (r *tarEntryReadCloser) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.left {
		p = p[:r.left]
	}
	n, err := r.tar.Read(p)
	r.left -= int64(n)
	if r.left == 0 && err == nil {
		return n, io.EOF
	}
	return n, err
}

func (r *tarEntryReadCloser) Close() error {
	return r.base.Close()
}

// resolveFile 解析符号链接，返回最终指向的文件（非目录），限制递归深度防止环。
func (v *TarFSView) resolveFile(fe *fileEntry, depth int) (*fileEntry, error) {
	if depth <= 0 {
		return nil, fmt.Errorf("symlink resolution too deep: %s", fe.Path)
	}
	if fe.Mode != ModeSymlink {
		return fe, nil
	}

	targetPath := fe.LinkTarget
	if targetPath == "" {
		return nil, fmt.Errorf("empty symlink target: %s", fe.Path)
	}
	if !strings.HasPrefix(targetPath, "/") {
		dir := path.Dir(fe.Path)
		targetPath = path.Join(dir, targetPath)
	}
	targetPath = normalizeTarPath(targetPath)
	target, ok := v.files[targetPath]
	if !ok {
		return nil, fmt.Errorf("symlink target not found: %s -> %s", fe.Path, targetPath)
	}
	return v.resolveFile(target, depth-1)
}
