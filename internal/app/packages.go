package app

import (
	"fmt"
	"loupe/internal/analyzer/alpine"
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

	fsView, err := extract.NewTarFsView(img)
	if err != nil {
		return fmt.Errorf("failed to build fs view: %w", err)
	}

	osAnalyzer, err := alpine.NewAlpineAnalyzer(fsView)
	if err != nil {
		return fmt.Errorf("failed to build os analyzer: %w", err)
	}
	osResult, err := osAnalyzer.Detect()
	if err != nil {
		return fmt.Errorf("failed to detect os info: %w", err)
	}
	fmt.Printf("OS INFO: %+v\n", osResult)

	pkgAnalyzer, err := alpine.NewPackageAnalyzer(osAnalyzer)
	if err != nil {
		return fmt.Errorf("failed to build pkg analyzer: %w", err)
	}
	pkgResult, err := pkgAnalyzer.Analyze()
	if err != nil {
		return fmt.Errorf("failed to get package info: %w", err)
	}
	fmt.Printf("OS PKG: %+v\n", pkgResult)

	return nil
}
