package app

import (
	"fmt"
	"loupe/internal/extract"
	"loupe/internal/inventory"
	"loupe/internal/provider"
	"loupe/internal/report"
	"os"
)

type PackagesRequest struct {
	ImageSourceType string
	ImageTarFile    string
	ReportFormat    string

	// 基于 docker.sock 的镜像来源参数
	ImageRef     string
	DockerSocket string
}

type PackagesService struct{}

func NewPackagesService() *PackagesService {
	return &PackagesService{}
}

func (s *PackagesService) Run(req *PackagesRequest) error {
	img, err := provider.NewImageProvider(req.ImageSourceType, provider.Args{
		TarPath:      req.ImageTarFile,
		ImageRef:     req.ImageRef,
		DockerSocket: req.DockerSocket,
	})
	if err != nil {
		return err
	}

	fsView, err := extract.NewFsView(req.ImageSourceType, extract.Args{ImageProvider: img})
	if err != nil {
		return fmt.Errorf("failed to build fs view: %w", err)
	}

	invBuilder := inventory.NewBuilder(fsView)
	inv, err := invBuilder.Build()
	if err != nil {
		return err
	}
	report, err := report.NewReporter(req.ReportFormat, report.Args{Inv: inv})
	if err != nil {
		return err
	}
	if err := report.InvRender(os.Stdout); err != nil {
		return fmt.Errorf("render inventory report failed: %w", err)
	}

	return nil
}
