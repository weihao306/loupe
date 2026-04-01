package provider

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"loupe/internal/utils"
	"os"
	"path/filepath"
)

type TarImage struct {
	// 原始镜像 tar 路径，仅用于调试或后续扩展
	tarPath string
	// rootDir 为首次解包镜像 tar 的根目录，用于访问 manifest / blobs / layers
	rootDir   string
	layers    []LayerMeta
	imageType string // image type: docker/oci
	config    any
	manifest  any
}

func NewTarProvider(args Args) (ImageProvider, error) {
	tarPath := args.TarPath
	// 解包镜像 tar 至临时目录，供后续重复使用
	rootDir, err := os.MkdirTemp("", "image-extract-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %w", err)
	}

	if err := utils.SafeUntar(tarPath, rootDir); err != nil {
		os.RemoveAll(rootDir)
		return nil, fmt.Errorf("failed to extract image tar: %w", err)
	}

	// 根据 layout 解析镜像结构
	if _, err := os.Stat(filepath.Join(rootDir, "oci-layout")); err == nil {
		tarImage, err := parseOCIImageTar(rootDir)
		if err != nil {
			os.RemoveAll(rootDir)
			return nil, fmt.Errorf("failed to parse oci image tar: %w", err)
		}
		tarImage.tarPath = tarPath
		tarImage.rootDir = rootDir
		tarImage.imageType = "oci"
		return tarImage, nil
	} else if os.IsNotExist(err) {
		tarImage, err := parseDockerImageTar(rootDir)
		if err != nil {
			os.RemoveAll(rootDir)
			return nil, fmt.Errorf("failed to parse docker image tar: %w", err)
		}
		tarImage.tarPath = tarPath
		tarImage.rootDir = rootDir
		tarImage.imageType = "docker"
		return tarImage, nil
	} else {
		os.RemoveAll(rootDir)
		return nil, fmt.Errorf("unknown error when parse image tar: %w", err)
	}

}

func parseDockerImageTar(rootDir string) (*TarImage, error) {
	file := filepath.Join(rootDir, "manifest.json")
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest.json: %w", err)
	}
	var manifests []DockerImageManifest
	if err := json.Unmarshal(data, &manifests); err != nil {
		return nil, fmt.Errorf("failed to parse manifest.json: %w", err)
	}
	if len(manifests) == 0 {
		return nil, fmt.Errorf("manifest.json is empty")
	}
	manifest := manifests[0]
	layers := make([]LayerMeta, 0, len(manifest.Layers))
	for i, layerPath := range manifest.Layers {
		layers = append(layers, LayerMeta{
			Digest:    layerPath,
			Index:     i,
			MediaType: "application/vnd.docker.image.rootfs.diff.tar", // 视作普通 tar
		})
	}
	return &TarImage{
		layers:   layers,
		manifest: manifest,
	}, nil
}

func parseOCIImageTar(rootDir string) (*TarImage, error) {
	indexPath := filepath.Join(rootDir, "index.json")
	indexData, err := os.ReadFile(indexPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read index.json: %w", err)
	}

	var index OCIImageIndex
	if err := json.Unmarshal(indexData, &index); err != nil {
		return nil, fmt.Errorf("failed to parse index.json: %w", err)
	}
	if len(index.Manifests) == 0 {
		return nil, fmt.Errorf("index.json contains no manifests")
	}

	// For now, only use the first manifest entry
	manifestDesc := index.Manifests[0]

	manifestBlobPath, err := utils.DigestToBlobPath(manifestDesc.Digest)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest digest %s: %w", manifestDesc.Digest, err)
	}

	manifestPath := filepath.Join(rootDir, manifestBlobPath)
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest blob %s: %w", manifestBlobPath, err)
	}

	// 优先按单个 OCIImageManifest 解析，其次尝试嵌套 index
	var manifest OCIImageManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil || len(manifest.Layers) == 0 {
		var nestedIndex OCIImageIndex
		if err2 := json.Unmarshal(manifestData, &nestedIndex); err2 != nil {
			return nil, fmt.Errorf("failed to parse manifest blob %s as manifest or index: %w", manifestBlobPath, err)
		}
		if len(nestedIndex.Manifests) == 0 {
			return nil, fmt.Errorf("nested index in manifest blob %s contains no manifests", manifestBlobPath)
		}

		selected := nestedIndex.Manifests[0]
		if index.Manifests[0].Platform != nil {
			want := index.Manifests[0].Platform
			for _, d := range nestedIndex.Manifests {
				if d.Platform != nil && d.Platform.Architecture == want.Architecture && d.Platform.OS == want.OS {
					selected = d
					break
				}
			}
		}

		nestedBlobPath, err := utils.DigestToBlobPath(selected.Digest)
		if err != nil {
			return nil, fmt.Errorf("invalid nested manifest digest %s: %w", selected.Digest, err)
		}
		nestedManifestPath := filepath.Join(rootDir, nestedBlobPath)
		nestedData, err := os.ReadFile(nestedManifestPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read nested manifest blob %s: %w", nestedBlobPath, err)
		}
		if err := json.Unmarshal(nestedData, &manifest); err != nil {
			return nil, fmt.Errorf("failed to parse nested manifest blob %s: %w", nestedBlobPath, err)
		}
	}

	layers := make([]LayerMeta, 0, len(manifest.Layers))
	for i, layerDesc := range manifest.Layers {
		// 只保留典型 layer mediaType，其余跳过
		mt := layerDesc.MediaType
		if mt == "" || mt == "application/vnd.oci.image.layer.v1.tar" || mt == "application/vnd.oci.image.layer.v1.tar+gzip" {
			layers = append(layers, LayerMeta{
				Digest:    layerDesc.Digest,
				Index:     i,
				MediaType: mt,
			})
		}
	}

	if len(layers) == 0 {
		return nil, fmt.Errorf("manifest contains no supported layers")
	}

	return &TarImage{
		layers:   layers,
		manifest: manifest,
		config:   manifest.Config,
	}, nil
}

func (img *TarImage) Layers() ([]LayerMeta, error) {
	return img.layers, nil
}

// OpenLayer 返回一个可直接喂给 archive/tar 的 ReadCloser。
// 对 docker layout：layer 文件为普通 tar；
// 对 oci：根据 MediaType 决定是否需要解 gzip。
func (img *TarImage) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	if img.rootDir == "" {
		return nil, fmt.Errorf("image rootDir is empty")
	}

	var layerPath string

	if img.imageType == "docker" {
		// Docker layout: manifest.Layers 中记录 tar 相对路径，例如 "abc/layer.tar"
		layerPath = filepath.Join(img.rootDir, lm.Digest)
	} else {
		// OCI layout: 使用 digest -> blobs/sha256/hex
		blobRel, err := utils.DigestToBlobPath(lm.Digest)
		if err != nil {
			return nil, fmt.Errorf("invalid layer digest %s: %w", lm.Digest, err)
		}
		layerPath = filepath.Join(img.rootDir, blobRel)
	}

	f, err := os.Open(layerPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open layer file %s: %w", layerPath, err)
	}

	// 根据 mediaType 判断是否需要解 gzip
	mt := lm.MediaType
	if mt == "application/vnd.oci.image.layer.v1.tar+gzip" || mt == "application/vnd.docker.image.rootfs.diff.tar.gzip" {
		gzr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("failed to create gzip reader for %s: %w", layerPath, err)
		}
		// 包装一个 ReadCloser，Close 时同时关闭 gzip.Reader 和底层文件
		return struct {
			io.Reader
			io.Closer
		}{
			Reader: gzr,
			Closer: closerFunc(func() error {
				_ = gzr.Close()
				return f.Close()
			}),
		}, nil
	}

	// 默认为普通 tar
	return f, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }
