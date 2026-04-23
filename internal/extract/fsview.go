package extract

import (
	"fmt"
	"io"
	"loupe/common"
	"loupe/internal/provider"
)

// FileMode 表示文件类型（简化版）。
type FileMode int

const (
	ModeUnknown FileMode = iota
	ModeRegular
	ModeDir
	ModeSymlink
)

// File 表示合成后文件系统中的一个文件或目录。
type File struct {
	Path       string
	Mode       FileMode
	Size       int64
	LinkTarget string // 当 ModeSymlink 时有效
}

// FSView 提供对最终“合成后 rootfs” 的只读视图。
type FSView interface {
	// Open 按容器内绝对路径（例如 "/etc/os-release"）打开文件。
	Open(path string) (io.ReadCloser, error)

	// Exists 判断路径是否存在（文件或目录）。
	Exists(path string) (bool, error)

	// Stat 返回路径的元信息。
	Stat(path string) (*File, error)
}

// fileEntry 记录最终视图中某个文件来自哪个 layer 以及在该 layer tar 内的路径。
type fileEntry struct {
	Path       string
	Mode       FileMode
	Size       int64
	LayerIdx   int    // 对应 provider.LayerMeta.Index
	TarPath    string // 在对应 layer tar 中的路径（hdr.Name 原值）
	LinkTarget string // 当 ModeSymlink 时，记录符号链接目标
}

type Args struct {
	ImageProvider provider.ImageProvider
}

func NewFsView(iType string, args Args) (FSView, error) {
	switch iType {
	case common.ImageSourceTypeTar:
		return NewTarFsView(args.ImageProvider)
	case common.ImageSourceTypeDocker, common.ImageSourceTypeContainerd:
		// docker 模式下，已经通过 provider 层把镜像抽象成相同的 ImageProvider 接口
		// 这里直接复用 TarFsView 的逻辑即可
		return NewTarFsView(args.ImageProvider)
	default:
		return nil, fmt.Errorf("unsupported image source type: %s", iType)
	}
}
