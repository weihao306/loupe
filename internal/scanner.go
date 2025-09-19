package internal

import (
	"loupe/internal/analyzer"
	"loupe/internal/vulnscan"
	"loupe/pkg/distribution"
	"loupe/pkg/layer"
	"loupe/pkg/packages"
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

type Inpsectors struct {
	Scan analyzer.Scanner
}
