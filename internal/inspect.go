package internal

import (
	"archive/tar"
	"context"
	"io"
	"log"
	"loupe/config"
	"loupe/pkg"
	"loupe/pkg/layer"
	"loupe/tools"
	"os"
	"path/filepath"
)

// Inspect get inspector struct
func Inspect(ctx context.Context, tempPath string, tarReader *tar.Reader) (*layer.Manifest, error) {
	image := layer.Manifest{}
	if err := image.GetLayers(ctx, tarReader, tempPath); err != nil {
		return nil, err
	}

	image.Localpath = tempPath

	return &image, nil
}

// mkFolder get current path and create a temp folder
func mkFolder(foldername string) string {
	pwd, _ := os.Getwd()
	tempFolder := filepath.Join(pwd, foldername)
	if !tools.FileExist(tempFolder) {
		os.MkdirAll(tempFolder, os.FileMode(0755))
	}

	return tempFolder
}

// Extract layers from inspector tar
func Extract(ctx context.Context, tarPath string, tarIO []io.ReadCloser) (*layer.Manifest, error) {
	var tarReader *tar.Reader
	tempPath := mkFolder(tools.RandomString())

	if tarIO == nil {
		image, err := os.Open(tarPath)

		if err != nil {
			return nil, err
		}
		defer image.Close()

		tarReader = tar.NewReader(image)
	} else {
		tarReader = tar.NewReader(tarIO[0])
	}

	if ctx.Value(config.CTX_TAR_TYPE) == "container" {
		err := pkg.Walk(tarReader, tempPath)
		if err != nil {
			log.Printf("extract tar file failed: %v", err)
		}
		// Get mount path
		if len(tarIO) > 1 {
			for _, mio := range tarIO[1:] {
				tarReader = tar.NewReader(mio)
				err = pkg.Walk(tarReader, tempPath)
				if err != nil {
					log.Printf("decompress mount path failed, error: %v", err)
					continue
				}
			}
		}
		img := &layer.Manifest{
			Localpath: tempPath,
			Hash:      "container",
		}
		return img, err
	}

	// need temp folder path to get layer.tar
	img, err := Inspect(ctx, tempPath, tarReader)
	if err != nil {
		log.Printf("Getting layers failed")
		return nil, err
	}

	// integrate all layers
	for _, l := range img.Layers {
		err := l.Integration(tempPath, l.Hash)
		if err != nil {
			continue
		}
	}

	return img, nil
}
