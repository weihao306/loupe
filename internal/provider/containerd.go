package provider

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/containerd/containerd"
	"github.com/containerd/containerd/content"
	"github.com/containerd/containerd/images"
	"github.com/containerd/containerd/images/archive"
	"github.com/containerd/containerd/namespaces"
	"github.com/opencontainers/go-digest"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
)

// ContainerdImageTarProvider 通过本机 containerd 访问已经存在的镜像。
//
// 工作模式与 [`internal/provider/docker.go`](internal/provider/docker.go:1) 保持一致：
//  1. "tar" 模式：
//     通过 containerd 的 Export API 导出整张镜像 tar，
//     再复用 NewTarProvider 进行解析。
//  2. "direct" 模式：
//     直接在内存中解析导出的 tar 流，不落盘中间文件。
//
// 注意：当前实现依赖 containerd 默认 namespace "default"；如需自定义，
// 可在 Args.Socket 里扩展语法或后续调整实现。
type ContainerdImageTarProvider struct {
	inner ImageProvider
}

// Layers 直接委托给内部实现。
func (c *ContainerdImageTarProvider) Layers() ([]LayerMeta, error) {
	return c.inner.Layers()
}

// OpenLayer 直接委托给内部实现。
func (c *ContainerdImageTarProvider) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	return c.inner.OpenLayer(lm)
}

// NewContainerdProvider 基于 containerd 的镜像来源实现。
// 要求：
//   - args.ImageRef: 必须为非空，格式为 image:tag 或 image@digest
//   - args.Socket: containerd.sock 路径，若为空则默认 /run/containerd/containerd.sock
//   - args.RunMode: "tar" 或 "direct"，为空时默认 "tar"。
//   - 不会自动拉取镜像，本地不存在时返回错误。
func NewContainerdProvider(args Args) (ImageProvider, error) {
	if args.ImageRef == "" {
		return nil, fmt.Errorf("image ref is empty for containerd source")
	}

	address := args.Socket
	if address == "" {
		address = "/run/containerd/containerd.sock"
	}

	mode := args.RunMode
	if mode == "" {
		mode = "tar"
	}

	cli, err := containerd.New(address)
	if err != nil {
		return nil, fmt.Errorf("failed to create containerd client: %w", err)
	}

	ctx := namespaces.WithNamespace(context.Background(), "default")

	switch mode {
	case "tar":
		return newContainerdImageTarProvider(ctx, cli, args)
	case "direct":
		return newContainerdImageDirectProvider(ctx, cli, args)
	default:
		return nil, fmt.Errorf("unsupported containerd mode: %s (supported: tar, direct)", mode)
	}
}

// newContainerdImageTarProvider 兼容 docker tar 模式：通过 containerd Export
// 导出镜像为 tar，再复用 NewTarProvider 解析。
func newContainerdImageTarProvider(ctx context.Context, cli *containerd.Client, args Args) (ImageProvider, error) {
	if args.Namespace != "" {
		ctx = namespaces.WithNamespace(ctx, args.Namespace)
	}
	img, err := cli.ImageService().Get(ctx, args.ImageRef)
	if err != nil {
		return nil, fmt.Errorf("failed to get image %s via containerd: %w", args.ImageRef, err)
	}

	pr, pw := io.Pipe()

	// 异步导出镜像到 pipe writer
	go func() {
		defer pw.Close()

		if err := cli.Export(ctx, pw, archive.WithImage(cli.ImageService(), img.Name)); err != nil {
			pw.CloseWithError(fmt.Errorf("containerd export failed for image %s (name=%s): %w",
				args.ImageRef, img.Name, err))
		}
	}()

	// 将 tar 流完整读入内存，再落盘临时文件，保持与 docker 实现行为接近。
	data, err := io.ReadAll(pr)
	if err != nil {
		return nil, fmt.Errorf("failed to read exported tar stream from containerd: %w", err)
	}

	// 落盘到临时文件供 NewTarProvider 使用
	file, err := os.CreateTemp("", "loupe-containerd-image-*.tar")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp image tar: %w", err)
	}

	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}

	if _, err := file.Write(data); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to write containerd image tar to temp file: %w", err)
	}

	if err := file.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to close temp image tar: %w", err)
	}

	inner, err := NewTarProvider(Args{TarPath: file.Name()})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to create tar provider from containerd image: %w", err)
	}

	return &ContainerdImageTarProvider{inner: inner}, nil
}

// newContainerdImageDirectProvider 通过 containerd API 细粒度解析 manifest / layers，
// 只在解析 manifest 时读取少量必要数据，layer 内容在 OpenLayer 时按需再从
// containerd content store 读取，避免将整个镜像 tar / layer 整体载入内存。
func newContainerdImageDirectProvider(ctx context.Context, cli *containerd.Client, args Args) (ImageProvider, error) {
	if args.Namespace != "" {
		ctx = namespaces.WithNamespace(ctx, args.Namespace)
	}

	img, err := cli.GetImage(ctx, args.ImageRef)
	if err != nil {
		return nil, fmt.Errorf("failed to get image %s via containerd: %w", args.ImageRef, err)
	}

	// 通过 ImageHandler 访问 image 的 descriptor 树，定位 manifest / layers 信息。
	cs := cli.ContentStore()
	type state struct {
		manifest *imagespec.Manifest
	}

	st := &state{}
	handler := images.HandlerFunc(func(ctx context.Context, desc imagespec.Descriptor) ([]imagespec.Descriptor, error) {
		switch desc.MediaType {
		// Docker v2 manifest
		case images.MediaTypeDockerSchema2Manifest:
			var m imagespec.Manifest
			r, err := cs.ReaderAt(ctx, desc)
			if err != nil {
				// 某些多架构镜像可能在当前平台下没有对应 manifest，直接忽略该分支。
				return nil, nil
			}
			defer r.Close()

			buf := make([]byte, desc.Size)
			if _, err := io.ReadFull(content.NewReader(r), buf); err != nil && err != io.EOF {
				return nil, fmt.Errorf("failed to read docker manifest blob %s: %w", desc.Digest.String(), err)
			}
			if err := json.Unmarshal(buf, &m); err != nil {
				return nil, fmt.Errorf("failed to unmarshal docker manifest blob %s: %w", desc.Digest.String(), err)
			}
			st.manifest = &m
			return append([]imagespec.Descriptor{m.Config}, m.Layers...), nil

		// Docker manifest list (index)
		case images.MediaTypeDockerSchema2ManifestList:
			var idx imagespec.Index
			r, err := cs.ReaderAt(ctx, desc)
			if err != nil {
				// 缺失的 index 视作无效，忽略该路径。
				return nil, nil
			}
			defer r.Close()

			buf := make([]byte, desc.Size)
			if _, err := io.ReadFull(content.NewReader(r), buf); err != nil && err != io.EOF {
				return nil, fmt.Errorf("failed to read docker index blob %s: %w", desc.Digest.String(), err)
			}
			if err := json.Unmarshal(buf, &idx); err != nil {
				return nil, fmt.Errorf("failed to unmarshal docker index blob %s: %w", desc.Digest.String(), err)
			}
			return idx.Manifests, nil

		// OCI image manifest
		case imagespec.MediaTypeImageManifest:
			var m imagespec.Manifest
			r, err := cs.ReaderAt(ctx, desc)
			if err != nil {
				// 多架构镜像可能在当前平台没有该 manifest，忽略错误继续尝试其他 manifest。
				return nil, nil
			}
			defer r.Close()

			buf := make([]byte, desc.Size)
			if _, err := io.ReadFull(content.NewReader(r), buf); err != nil && err != io.EOF {
				return nil, fmt.Errorf("failed to read oci manifest blob %s: %w", desc.Digest.String(), err)
			}
			if err := json.Unmarshal(buf, &m); err != nil {
				return nil, fmt.Errorf("failed to unmarshal oci manifest blob %s: %w", desc.Digest.String(), err)
			}
			st.manifest = &m
			return append([]imagespec.Descriptor{m.Config}, m.Layers...), nil

		// OCI image index
		case imagespec.MediaTypeImageIndex:
			var idx imagespec.Index
			r, err := cs.ReaderAt(ctx, desc)
			if err != nil {
				// 某些 index entry 对当前节点不可用时，忽略该 index。
				return nil, nil
			}
			defer r.Close()

			buf := make([]byte, desc.Size)
			if _, err := io.ReadFull(content.NewReader(r), buf); err != nil && err != io.EOF {
				return nil, fmt.Errorf("failed to read oci index blob %s: %w", desc.Digest.String(), err)
			}
			if err := json.Unmarshal(buf, &idx); err != nil {
				return nil, fmt.Errorf("failed to unmarshal oci index blob %s: %w", desc.Digest.String(), err)
			}
			return idx.Manifests, nil
		default:
			return nil, nil
		}
	})

	if err := images.Walk(ctx, handler, img.Target()); err != nil {
		return nil, fmt.Errorf("failed to walk image %s descriptors: %w", args.ImageRef, err)
	}

	if st.manifest == nil {
		return nil, fmt.Errorf("containerd image %s has no manifest", args.ImageRef)
	}

	// 根据 manifest 中的 layer descriptors 构建 LayerMeta 列表。注意这里复用
	// descriptor.Digest 作为 LayerMeta.Digest，后续 OpenLayer 会基于该 digest
	// 从 content store 中打开对应的 blob，实现按需访问。
	metas := make([]LayerMeta, 0, len(st.manifest.Layers))
	for idx, l := range st.manifest.Layers {
		metas = append(metas, LayerMeta{
			Digest:    l.Digest.String(),
			Index:     idx,
			MediaType: l.MediaType,
		})
	}

	return &ContainerdImageDirectProvider{
		client:   cli,
		ctx:      ctx,
		layers:   metas,
		cs:       cs,
		manifest: st.manifest,
	}, nil
}

// ContainerdImageDirectProvider 基于 containerd content store 按需打开 layer blob，
// 不在初始化阶段整体读入 layer 数据。
type ContainerdImageDirectProvider struct {
	client   *containerd.Client
	ctx      context.Context
	cs       content.Store
	manifest *imagespec.Manifest
	layers   []LayerMeta
}

func (c *ContainerdImageDirectProvider) Layers() ([]LayerMeta, error) {
	return c.layers, nil
}

// OpenLayer 通过 manifest 中的 layer descriptor.Digest 从 containerd content store
// 打开对应的 blob，并返回一个 ReadCloser；调用方可以按需流式读取 layer 内容。
func (c *ContainerdImageDirectProvider) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	// Digest 直接存储为字符串形式，使用 digest.Parse 还原。
	d, err := digest.Parse(lm.Digest)
	if err != nil {
		return nil, fmt.Errorf("invalid layer digest %s: %w", lm.Digest, err)
	}

	// 从 manifest 中找到对应 descriptor，获取 size / mediatype 等信息。
	var desc *imagespec.Descriptor
	for i := range c.manifest.Layers {
		if c.manifest.Layers[i].Digest == d {
			desc = &c.manifest.Layers[i]
			break
		}
	}
	if desc == nil {
		return nil, fmt.Errorf("layer descriptor not found for digest %s", lm.Digest)
	}

	r, err := c.cs.ReaderAt(c.ctx, *desc)
	if err != nil {
		return nil, fmt.Errorf("failed to open layer blob %s from containerd content store: %w", lm.Digest, err)
	}

	// 将 ReaderAt 包装为顺序 Reader
	baseReader := content.NewReader(r)

	// 根据 mediaType 判断是否需要解 gzip，逻辑参考 tar provider。
	mt := lm.MediaType
	if mt == "application/vnd.oci.image.layer.v1.tar+gzip" || mt == "application/vnd.docker.image.rootfs.diff.tar.gzip" {
		gzr, err := gzip.NewReader(baseReader)
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("failed to create gzip reader for layer %s: %w", lm.Digest, err)
		}
		// 包装一个 ReadCloser，Close 时同时关闭 gzip.Reader 和底层 ReaderAt
		return struct {
			io.Reader
			io.Closer
		}{
			Reader: gzr,
			Closer: closerFunc(func() error {
				_ = gzr.Close()
				return r.Close()
			}),
		}, nil
	}

	// 默认为普通 tar：直接把顺序 Reader + ReaderAt 组合成 ReadCloser
	return struct {
		io.Reader
		io.Closer
	}{
		Reader: baseReader,
		Closer: r,
	}, nil
}
