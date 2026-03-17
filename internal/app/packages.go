package app

import (
	"fmt"
	"loupe/internal/extract"
	"loupe/internal/provider"
)

type PackagesRequest struct {
	InputTarFile string
	ReportFormat string
}

type PackagesService struct {
}

func NewPackagesService() *PackagesService {
	return &PackagesService{}
}

func (s *PackagesService) Run(req *PackagesRequest) error {
	if req.InputTarFile == "" {
		return fmt.Errorf("input tar file path is required")
	}

	img, err := provider.NewTarProvider(req.InputTarFile)
	if err != nil {
		return fmt.Errorf("failed to read image: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return fmt.Errorf("failed to read image layers: %w", err)
	}

	if len(layers) == 0 {
		return fmt.Errorf("no layers found in image")
	}

	for _, lm := range layers {
		fmt.Printf("layer %d: %s\n", lm.Index, lm.Digest)
	}

	// 2. extract 层：构建 FS 视图
	fsView, err := extract.NewTarFsView(img)
	if err != nil {
		return fmt.Errorf("failed to build fs view: %w", err)
	}
	_ = fsView

	// fmt.Printf("fsview: %+v", fsView)

	return nil
}
