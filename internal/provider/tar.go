package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"loupe/internal/utils"
	"os"
	"path/filepath"
)

type TarImage struct {
	tarPath   string
	layers    []LayerMeta
	imageType string // image type: docker/oci
	config    any
	manifest  any
}

func NewTarProvider(tarPath string) (*TarImage, error) {
	tempDir, err := os.MkdirTemp("", "image-extract-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	if err := utils.SafeUntar(tarPath, tempDir); err != nil {
		return nil, fmt.Errorf("failed to extract image tar: %w", err)
	}

	var img *TarImage

	if _, err := os.Stat(filepath.Join(tempDir, "oci-layout")); err == nil {
		img, err = parseOCIImageTar(tempDir)
		if err != nil {
			return nil, fmt.Errorf("failed to parse oci image tar: %w", err)
		}
		img.imageType = "oci"
	} else if os.IsNotExist(err) {
		img, err = parseDockerImageTar(tempDir)
		if err != nil {
			return nil, fmt.Errorf("failed to parse docker image tar: %w", err)
		}
		img.imageType = "docker"
	} else {
		return nil, fmt.Errorf("unknown error when parse image tar: %w", err)
	}

	if img == nil {
		return nil, fmt.Errorf("unsupported or invalid image tar")
	}

	img.tarPath = tarPath
	return img, nil
}

func parseDockerImageTar(tempDir string) (*TarImage, error) {
	file := filepath.Join(tempDir, "manifest.json")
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
			Digest: layerPath,
			Index:  i,
		})
	}
	return &TarImage{
		layers:   layers,
		manifest: manifest,
	}, nil
}

func parseOCIImageTar(tempDir string) (*TarImage, error) {
	indexPath := filepath.Join(tempDir, "index.json")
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

	manifestPath := filepath.Join(tempDir, manifestBlobPath)
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest blob %s: %w", manifestBlobPath, err)
	}

	// Manifest blob may be either a single manifest or an image index (list).
	// Try to decode as OCIImageManifest first; if that fails, fall back to OCIImageIndex
	// and pick the first manifest matching the platform from the top-level index (if any),
	// otherwise the first entry.
	var manifest OCIImageManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil || len(manifest.Layers) == 0 {
		// Not a direct image manifest or invalid, try as nested index (manifest list)
		var nestedIndex OCIImageIndex
		if err2 := json.Unmarshal(manifestData, &nestedIndex); err2 != nil {
			return nil, fmt.Errorf("failed to parse manifest blob %s as manifest or index: %w", manifestBlobPath, err)
		}
		if len(nestedIndex.Manifests) == 0 {
			return nil, fmt.Errorf("nested index in manifest blob %s contains no manifests", manifestBlobPath)
		}

		// Try to find a manifest with same platform as the top-level index first manifest (if any),
		// otherwise just take the first.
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
		nestedManifestPath := filepath.Join(tempDir, nestedBlobPath)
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
		layers = append(layers, LayerMeta{
			Digest: layerDesc.Digest,
			Index:  i,
		})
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

func (img *TarImage) OpenLayer(lm LayerMeta) (io.ReadCloser, error) {
	tempDir, err := os.MkdirTemp("", "image-extract-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	if err := utils.SafeUntar(img.tarPath, tempDir); err != nil {
		return nil, fmt.Errorf("failed to extract image tar: %w", err)
	}

	var layerPath string
	// Docker layout stores layer tars by relative path in manifest.Layers (e.g. "abc/layer.tar").
	// OCI layout stores blobs under blobs/<algo>/<hex>, we already stored digest in LayerMeta.Digest.
	if filepath.IsAbs(lm.Digest) || filepath.Dir(lm.Digest) != "." && filepath.Ext(lm.Digest) == ".tar" {
		// Looks like a docker-style relative path inside tar
		layerPath = filepath.Join(tempDir, lm.Digest)
	} else {
		// Treat as OCI digest
		blobRel, err := utils.DigestToBlobPath(lm.Digest)
		if err != nil {
			return nil, fmt.Errorf("invalid layer digest %s: %w", lm.Digest, err)
		}
		layerPath = filepath.Join(tempDir, blobRel)
	}

	file, err := os.Open(layerPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open layer file %s: %w", layerPath, err)
	}
	return file, nil
}
