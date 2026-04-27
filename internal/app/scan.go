package app

import (
	"context"
	"fmt"
	"loupe/internal/extract"
	"loupe/internal/inventory"
	"loupe/internal/logger"
	"loupe/internal/matcher"
	"loupe/internal/provider"
	"loupe/internal/report"
	"loupe/internal/vulndb"
	"os"
)

type ScanRequest struct {
	ImageTarFile    string
	DBPath          string
	ReportFormat    string
	ImageSourceType string

	// 基于 docker.sock 的镜像来源参数
	ImageRef     string
	DockerSocket string
	RunMode      string
	Namespace    string // containerd namespace
}

type ScanService struct {
	db *vulndb.DB
}

func NewScanService() *ScanService {
	return &ScanService{}
}

func (s *ScanService) Scan(req *ScanRequest) error {
	ctx := context.Background()
	if s.db == nil {
		db, err := vulndb.Open(req.DBPath, "")
		if err != nil {
			return fmt.Errorf("open db: %w", err)
		}
		err = db.Validate(ctx)
		if err != nil {
			return err
		}
		s.db = db
	}

	img, err := provider.NewImageProvider(req.ImageSourceType, provider.Args{
		TarPath:  req.ImageTarFile,
		ImageRef: req.ImageRef,
		Socket:   req.DockerSocket,
		RunMode:  req.RunMode,
		Namespace: req.Namespace,
	})
	if err != nil {
		return err
	}
	logger.DebugCtx(ctx, "image provider created")

	fsView, err := extract.NewFsView(req.ImageSourceType, extract.Args{ImageProvider: img})
	if err != nil {
		return fmt.Errorf("failed to build fs view: %w", err)
	}
	logger.DebugCtx(ctx, "fs view created")

	invBuilder := inventory.NewBuilder(fsView)
	logger.DebugCtx(ctx, "start build inventory")
	inv, err := invBuilder.Build()
	if err != nil {
		return err
	}
	logger.DebugCtx(ctx, "inventory built", "os_family", inv.OS.ID, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))

	logger.DebugCtx(ctx, "new matcher for os", "os_family", inv.OS.ID)
	matcher, err := matcher.NewMatcher(inv.OS.ID, s.db)
	if err != nil {
		return err
	}

	logger.DebugCtx(ctx, "start matching inventory", "os_family", inv.OS.ID, "os_version", inv.OS.Version, "pkg_count", len(inv.Packages))
	vulns, err := matcher.MatchInventory(ctx, inv)
	logger.DebugCtx(ctx, "match inventory returned", "vuln_count", len(vulns), "err", err)
	if err != nil {
		return fmt.Errorf("match inventory failed: %w", err)
	}
	logger.InfoCtx(ctx, "vulnerabilities matched", "count", len(vulns))

	logger.DebugCtx(ctx, "new reporter", "format", req.ReportFormat)
	rpt, err := report.NewReporter(req.ReportFormat, report.Args{Inv: inv, Vulns: vulns})
	if err != nil {
		return err
	}
	logger.DebugCtx(ctx, "start render vuln report")
	if err := rpt.VulnRender(os.Stdout); err != nil {
		return fmt.Errorf("render vuln report failed: %w", err)
	}
	logger.DebugCtx(ctx, "render vuln report done")

	logger.DebugCtx(ctx, "scan done")

	return nil
}
