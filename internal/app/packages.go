package app

import (
	"fmt"
	"loupe/common"
	"loupe/internal/extract"
	"loupe/internal/inventory"
	"loupe/internal/provider"
	"loupe/internal/report"
	"os"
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

	inv := inventory.NewBuilder(fsView)
	osView, err := inv.Build()
	if err != nil {
		return err
	}
	switch req.ReportFormat {
	case common.ReportFormatJSON:
		rw := report.NewJSONReport(osView)
		rw.Render(os.Stdout)
	case common.ReportFormatTable:
		tw := report.NewTableReport(osView)
		tw.Render(os.Stdout)
	}

	return nil
}
