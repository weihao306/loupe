package provider

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/moby/moby/client"
)

// DockerImageTarProvider 通过本机 docker.sock 访问已经存在的镜像。
//
// 目前支持两种工作模式：
//  1. "tar" 模式（兼容原实现）：
//     通过 Docker Engine 的 ImageSave API 导出整张镜像 tar，
//     落盘到临时文件，再复用 TarProvider 进行解析。
//  2. "direct" 模式：
//     通过 Docker API 直接按层解析镜像元数据和 layer 内容，
//     不再生成整体 image tar 临时文件。
type DockerImageTarProvider struct {
	inner ImageProvider
}

// Layers 直接委托给内部 TarImage 实现。
func (d *DockerImageTarProvider) Layers() ([]LayerMeta, error) {
	return d.inner.Layers()
}

// OpenLayer 直接委托给内部 TarImage 实现。
func (d *DockerImageTarProvider) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	return d.inner.OpenLayer(lm)
}

// NewDockerImageProvider 基于 docker.sock 的镜像来源实现。
// 要求：
//   - args.ImageRef: 必须为非空，格式为 image:tag 或 image@digest
//   - args.DockerSocket: docker.sock 路径，若为空则默认 /var/run/docker.sock
//   - args.DockerMode: "tar" 或 "direct"，为空时默认 "tar"。
//   - 不会自动 docker pull，本地不存在镜像时直接返回错误。
func NewDockerProvider(args Args) (ImageProvider, error) {
	if args.ImageRef == "" {
		return nil, fmt.Errorf("image ref is empty for docker source")
	}

	socketPath := args.Socket
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}

	mode := args.RunMode
	if mode == "" {
		mode = "tar"
	}

	host := "unix://" + socketPath

	cli, err := client.New(client.WithHost(host))
	if err != nil {
		return nil, fmt.Errorf("failed to create docker client: %w", err)
	}

	switch mode {
	case "tar":
		return newDockerImageTarProvider(cli, args)
	case "direct":
		return newDockerImageDirectProvider(cli, args)
	default:
		return nil, fmt.Errorf("unsupported docker mode: %s (supported: tar, direct)", mode)
	}
}

// newDockerImageTarProvider 兼容旧实现：通过 ImageSave 导出整张镜像 tar 再复用 TarProvider。
func newDockerImageTarProvider(cli *client.Client, args Args) (ImageProvider, error) {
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

	return &DockerImageTarProvider{inner: inner}, nil
}

// newDockerImageDirectProvider 基于 Docker Engine 的 ImageSave API，
// 直接在内存中解析 docker save 产生的多镜像 tar 流，而不复用现有 TarProvider。
//
// 实现思路：
//  1. 调用 cli.ImageSave(ctx, []string{imageRef}) 获取 tar 流（与 docker save 等价）；
//  2. 在内存中解析：
//     - 读取 manifest.json（数组，通常只有一个元素）；
//     - 收集所有 layer tar 以及 config JSON 的内容；
//  3. 将 manifest 中的 Layers 映射到内部 LayerMeta 列表（Digest 使用 layer 路径名）；
//  4. 将每个 layer tar 的内容缓存在内存中，OpenLayer 时根据 LayerMeta.Digest 返回对应内容。
//
// 该实现不依赖中间 tar 文件，也不依赖 TarProvider，完全由 docker API 驱动。
// 注意：为了简单起见，目前会把所有 layer 内容读取到内存中，不适合超大镜像场景。
func newDockerImageDirectProvider(cli *client.Client, args Args) (ImageProvider, error) {
	ctx := context.Background()

	// 通过 Docker API 获取镜像导出 tar 流。
	reader, err := cli.ImageSave(ctx, []string{args.ImageRef})
	if err != nil {
		return nil, fmt.Errorf("failed to save image %s via docker.sock (direct mode): %w", args.ImageRef, err)
	}
	defer reader.Close()

	// 在内存中解析 docker save 生成的 tar 流。
	type layerData struct {
		name string
		data []byte
	}

	var (
		manifest DockerImageManifest
		layers   []layerData
	)

	tarReader := tar.NewReader(reader)
	for {
		hdr, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read docker image tar stream: %w", err)
		}

		if hdr.FileInfo().IsDir() {
			continue
		}

		switch hdr.Name {
		case "manifest.json":
			var manifests []DockerImageManifest
			b, err := io.ReadAll(tarReader)
			if err != nil {
				return nil, fmt.Errorf("failed to read manifest.json from docker image tar stream: %w", err)
			}
			if err := json.Unmarshal(b, &manifests); err != nil {
				return nil, fmt.Errorf("failed to unmarshal manifest.json: %w", err)
			}
			if len(manifests) == 0 {
				return nil, fmt.Errorf("empty manifest.json in docker image tar stream")
			}
			manifest = manifests[0]
		default:
			// 其余文件（config.json、layer tar 等）全部缓存，后续再按名称匹配。
			b, err := io.ReadAll(tarReader)
			if err != nil {
				return nil, fmt.Errorf("failed to read entry %s from docker image tar stream: %w", hdr.Name, err)
			}
			layers = append(layers, layerData{name: hdr.Name, data: b})
		}
	}

	if manifest.Config == "" || len(manifest.Layers) == 0 {
		return nil, fmt.Errorf("invalid docker image manifest: missing config or layers")
	}

	// 建立 name -> data 映射，便于根据 manifest 中的路径快速取回内容。
	contentByName := make(map[string][]byte, len(layers))
	for _, l := range layers {
		contentByName[l.name] = l.data
	}

	// 将 manifest.Layers 映射到内部 LayerMeta。
	metas := make([]LayerMeta, 0, len(manifest.Layers))
	for idx, name := range manifest.Layers {
		if _, ok := contentByName[name]; !ok {
			return nil, fmt.Errorf("layer %s not found in docker image tar stream", name)
		}
		metas = append(metas, LayerMeta{
			Digest:    name, // 这里用 layer 路径名作为 Digest 占位
			Index:     idx,
			MediaType: "application/vnd.docker.image.rootfs.diff.tar", // 近似 OCI layer mediaType
		})
	}

	return &DockerImageDirectProvider{
		layers:        metas,
		contentByName: contentByName,
	}, nil
}

// DockerImageDirectProvider 是完全基于 docker API 的镜像 provider：
// - 构造时通过 ImageSave 解析出 manifest 和各 layer 内容；
// - Layers 返回所有 layer 元数据；
// - OpenLayer 根据 LayerMeta.Digest（此处为 layer 路径名）返回对应 tar 数据流。
//
// 当前实现将完整 layer 内容缓存在内存中，简单直观但不适合超大镜像；
// 后续可扩展为将内容落盘到临时文件，或通过更细粒度的 Docker API 按需拉取。
type DockerImageDirectProvider struct {
	layers        []LayerMeta
	contentByName map[string][]byte
}

func (d *DockerImageDirectProvider) Layers() ([]LayerMeta, error) {
	return d.layers, nil
}

func (d *DockerImageDirectProvider) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	data, ok := d.contentByName[lm.Digest]
	if !ok {
		return nil, fmt.Errorf("layer content not found for digest/name: %s", lm.Digest)
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}
