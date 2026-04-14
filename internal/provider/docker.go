package provider

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/moby/moby/client"
)

// DockerSockImage 通过本机 docker.sock 访问已经存在的镜像，
// 将其以 tar 形式导出到临时文件，再复用 TarImage 解析逻辑。
type DockerSockImage struct {
	// 复用已有 TarImage 作为实际的 ImageProvider 实现
	inner ImageProvider
}

// NewDockerSockProvider 基于 docker.sock 的镜像来源实现。
// 要求：
//   - args.ImageRef: 必须为非空，格式为 image:tag 或 image@digest
//   - args.DockerSocket: docker.sock 路径，若为空则默认 /var/run/docker.sock
//   - 不会自动 docker pull，本地不存在镜像时直接返回错误。
func NewDockerSockProvider(args Args) (ImageProvider, error) {
	if args.ImageRef == "" {
		return nil, fmt.Errorf("image ref is empty for docker source")
	}

	socketPath := args.DockerSocket
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}

	host := "unix://" + socketPath

	cli, err := client.New(client.WithHost(host))
	if err != nil {
		return nil, fmt.Errorf("failed to create docker client: %w", err)
	}

	ctx := context.Background()

	// 通过 docker 守护进程导出镜像为 tar 流。
	reader, err := cli.ImageSave(ctx, []string{args.ImageRef})
	if err != nil {
		return nil, fmt.Errorf("failed to save image %s via docker.sock: %w", args.ImageRef, err)
	}
	defer reader.Close()

	// 将 tar 流落盘到临时文件，之后复用 NewTarProvider 解析。
	// 这里不在成功路径上删除临时文件，与 TarImage 的临时目录行为保持一致，
	// 由操作系统在进程结束时回收。
	file, err := os.CreateTemp("", "loupe-image-*.tar")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp image tar: %w", err)
	}

	// 出错时确保清理临时文件
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}

	if _, err := io.Copy(file, reader); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to write image tar to temp file: %w", err)
	}

	// 回到文件开头，便于后续读取（虽然 NewTarProvider 只用路径，但保持一致性）
	if _, err := file.Seek(0, 0); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to seek temp image tar: %w", err)
	}

	// 不在此处关闭文件，让后续 Tar 解包阶段能够打开同一路径。
	// 这里仅关闭描述符，路径仍然可用。
	if err := file.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to close temp image tar: %w", err)
	}

	// 通过已有的 TarProvider 解析镜像 tar。
	inner, err := NewTarProvider(Args{TarPath: file.Name()})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to create tar provider from docker image: %w", err)
	}

	return &DockerSockImage{inner: inner}, nil
}

// Layers 直接委托给内部 TarImage 实现。
func (d *DockerSockImage) Layers() ([]LayerMeta, error) {
	return d.inner.Layers()
}

// OpenLayer 直接委托给内部 TarImage 实现。
func (d *DockerSockImage) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	return d.inner.OpenLayer(lm)
}
