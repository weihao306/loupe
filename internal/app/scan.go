package app

import (
	"context"
	"fmt"
	"loupe/common"
	"loupe/internal/extract"
	"loupe/internal/inventory"
	"loupe/internal/matcher"
	"loupe/internal/provider"
	"loupe/internal/report"
	"loupe/internal/vulndb"
	"os"
)

type ScanRequest struct {
	DBPath       string
	ImageTarFile string
	ReportFormat string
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
	img, err := provider.NewTarProvider(req.ImageTarFile)
	if err != nil {
		return fmt.Errorf("failed to read image: %w", err)
	}
	fsView, err := extract.NewTarFsView(img)
	if err != nil {
		return fmt.Errorf("failed to build fs view: %w", err)
	}
	invBuilder := inventory.NewBuilder(fsView)
	inv, err := invBuilder.Build()
	if err != nil {
		return err
	}
	switch inv.OS.Family {
	case common.OSAlpine:
		alpineMatcher := matcher.NewAlpineMatcher(s.db)
		vulns, err := alpineMatcher.MatchInventory(ctx, inv)
		if err != nil {
			return fmt.Errorf("match alpine package vulns failed: %w", err)
		}
		doReport(req, inv, vulns)
	default:
		return fmt.Errorf("not support this os: %s", inv.OS.Family)
	}
	return nil
}

func doReport(req *ScanRequest, inv *inventory.Inventory, vulns []vulndb.MatchedVuln) {
	switch req.ReportFormat {
	case common.ReportFormatJSON:
		reporter := report.NewJSONVulnReport(inv, vulns)
		reporter.Render(os.Stdout)
	case common.ReportFormatTable:
		reporter := report.NewTableVulnReport(inv, vulns)
		reporter.Render(os.Stdout)
	default:
		fmt.Println("not support output type")
	}
}
