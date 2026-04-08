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
	DBPath          string
	ImageTarFile    string
	ReportFormat    string
	ImageSourceType string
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
	img, err := provider.NewImageProvider(req.ImageSourceType, provider.Args{TarPath: req.ImageTarFile})
	if err != nil {
		return fmt.Errorf("failed to read image: %w", err)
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
	matcher, err := matcher.NewMatcher(inv.OS.ID, s.db)
	if err != nil {
		return err
	}
	vulns, err := matcher.MatchInventory(ctx, inv)
	if err != nil {
		return fmt.Errorf("match inventory failed: %w", err)
	}
	logger.InfoCtx(ctx, "vulnerabilities matched", "count", len(vulns))
	report, err := report.NewReporter(req.ReportFormat, report.Args{Inv: inv, Vulns: vulns})
	if err != nil {
		return err
	}
	if err := report.VulnRender(os.Stdout); err != nil {
		return fmt.Errorf("render vuln report failed: %w", err)
	}

	return nil
}
