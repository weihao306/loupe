package inspector

import (
	"context"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/containerd/containerd"
	"github.com/containerd/containerd/images/archive"
	"github.com/containerd/containerd/namespaces"
)

func (ca *ContainerdApi) GetImageName(imageID string) ([]io.ReadCloser, error) { // imageID可能是镜像名(标签)，也可能是镜像id
	nsctx := namespaces.WithNamespace(context.Background(), ca.namespace)
	var readers []io.ReadCloser

	// 获取所有镜像
	images, err := ca.client.ListImages(nsctx)
	if err != nil {
		return nil, err
	}

	// 查找匹配的镜像
	var matched []containerd.Image
	for _, img := range images {
		if strings.Contains(img.Name(), imageID) || strings.Contains(img.Target().Digest.String(), imageID) {
			matched = append(matched, img)
		}
	}

	if len(matched) == 0 {
		return nil, fmt.Errorf("no images matched %q", imageID)
	}

	var cleanupFuncs []func()
	// 为每个匹配的镜像创建导出流
	for _, img := range matched {
		pr, pw := io.Pipe()
		readers = append(readers, pr)

		cleanupFuncs = append(cleanupFuncs, func() { pw.Close() }) // 记录清理函数
		go func(image containerd.Image) {
			defer pw.Close()
			opts := []archive.ExportOpt{
				archive.WithImage(ca.client.ImageService(), img.Name()),
			}
			if err := ca.client.Export(nsctx, pw, opts...); err != nil {
				log.Printf("Get iamge failed for %s: %v", image.Name(), err)
				pw.CloseWithError(fmt.Errorf("failed to export image %s: %w", img.Name(), err))
			}

		}(img)
	}

	// 确保错误时清理资源
	if err != nil {
		for _, cleanup := range cleanupFuncs {
			cleanup()
		}
		for _, r := range readers {
			r.Close()
		}
		return nil, err
	}

	return readers, nil
}
