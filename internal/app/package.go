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
	ImageTarFile string
	ReportFormat string
}

type PackagesService struct {
}

func NewPackagesService() *PackagesService {
	return &PackagesService{}
}

func (s *PackagesService) Run(req *PackagesRequest) error {
	img, err := provider.NewTarProvider(req.ImageTarFile)
	if err != nil {
		return fmt.Errorf("failed to read image: %w", err)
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
		rw := report.NewJSONInvReport(osView)
		rw.Render(os.Stdout)
	case common.ReportFormatTable:
		tw := report.NewTableInvReport(osView)
		tw.Render(os.Stdout)
	}

	return nil
}
