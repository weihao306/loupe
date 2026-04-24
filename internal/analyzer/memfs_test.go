package analyzer

import (
	"bytes"
	"fmt"
	"io"
	"loupe/internal/extract"
	"path"
	"strings"
)

// memFSView 是一个极简 FSView 测试实现（满足 analyzer 需求）：
// - 仅支持 Exists/Open
// - path 统一按容器内绝对路径处理
type memFSView struct {
	files map[string][]byte
}

func newMemFSView() *memFSView {
	return &memFSView{files: map[string][]byte{}}
}

func (m *memFSView) WithFile(p string, content []byte) *memFSView {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	m.files[p] = content
	return m
}

func (m *memFSView) Open(p string) (io.ReadCloser, error) {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	b, ok := m.files[p]
	if !ok {
		return nil, fmt.Errorf("file not found: %s", p)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memFSView) Exists(p string) (bool, error) {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	_, ok := m.files[p]
	return ok, nil
}

func (m *memFSView) Stat(p string) (*extract.File, error) {
	// analyzer 的单测不依赖 Stat；这里提供最小实现避免接口不满足。
	exists, _ := m.Exists(p)
	if !exists {
		return nil, fmt.Errorf("not found: %s", p)
	}
	return &extract.File{Path: p, Mode: extract.ModeRegular, Size: int64(len(m.files[path.Clean(p)]))}, nil
}
