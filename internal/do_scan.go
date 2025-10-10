package internal

import (
	"context"
	"io"
	"log"
	"loupe/config"
	"loupe/internal/report"
	"loupe/internal/vulnscan"
	"loupe/pkg/distribution"
	"loupe/pkg/layer"
	"loupe/pkg/packages"
	"loupe/pkg/vulnlib"
	"os"
	"sync"
)

type Vuln struct {
	Scan vulnscan.Scanner
	// get layer information
	Mani *layer.Manifest
	// get os release
	OsRelease *distribution.OsVersion
	// list all installed packages
	Packs *packages.Packages
}

func DoScan(ctx context.Context, tarFile string, tarIO []io.ReadCloser) {
	var wg sync.WaitGroup
	var m *layer.Manifest

	// Get vulnerability database
	if !ctx.Value(config.CTX_SKIP_UPDATE).(bool) {
		err := vulnlib.Fetch(ctx)
		if err != nil {
			log.Printf("failed to get vulnerability database")
		}
	}

	if ctx.Value(config.CTX_TAR_TYPE).(string) == "filesystem" {
		log.Print(config.Green("Begin to analyze the layer"))
		// Extract tar file to local folder
		var err error
		m, err = Extract(ctx, tarFile, tarIO)
		if err != nil {
			log.Printf("Extract container failed, error: %v\n"+
				"\tTips: try to use the container scan", err)
			return
		}
	} else {
		// Use path directly
		m = &layer.Manifest{
			Localpath: tarFile,
		}
	}

	osVersion, _ := distribution.DetectOs(ctx, *m)
	log.Printf("Detect OS: %s", osVersion.OID)

	vulns := &Vuln{
		OsRelease: osVersion,
		Mani:      m,
		Packs: &packages.Packages{
			Mani:      *m,
			OsRelease: *osVersion,
		},
	}

	packs := vulns.Packs
	err := packs.GetAppPack(ctx)
	if err != nil {
		log.Printf("package error %v", err)
	}

	scanner := vulns.Scan
	err = scanner.Scan(ctx, m, packs)
	if err != nil {
		log.Printf("scan error %v", err)
	}

	if ctx.Value(config.CTX_TAR_TYPE).(string) == "filesystem" {
		goto rep
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if len(tarIO) > 0 {
			for _, f := range tarIO {
				f.Close()
			}
		}

		// Check directory is legal
		pwd, err := os.Getwd()
		if err != nil {
			log.Printf("failed to remove %s : %v", m.Localpath, err)
		}
		if pwd == m.Localpath {
			return
		}

		err = os.RemoveAll(m.Localpath)
		if err != nil {
			log.Printf("failed to remove %s : %v", m.Localpath, err)
		}
	}()

rep:
	err = report.ResolveAnalysisData(ctx, scanner)
	if err != nil {
		log.Printf("report error %v", err)
	}

	err = report.ScanToJson(ctx, scanner)
	if err != nil {
		log.Printf("saving error %v", err)
	}

	wg.Wait()
}
