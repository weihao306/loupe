package vulnscan

import (
	"context"
	"loupe/pkg/layer"
	"loupe/pkg/packages"
	"loupe/pkg/vulnlib"
)

type Scanner struct {
	Vulnerabilities int
	Vulns           []*vulnComponent
	VulnDB          vulnlib.Client

	VulnPacks packages.Packages
}

type vulnComponent struct {
	Name           string
	CurrentVersion string
	Type           string

	CVEID             string
	VulnerableVersion string
	Level             string
	PublishDate       string
	Desc              string
	Score             float64
}

func (ps *Scanner) Scan(ctx context.Context, m *layer.Manifest, p *packages.Packages) error {
	return nil
}
