package vulnscan

import (
	"context"
	"log"
	"loupe/config"
	"loupe/pkg/layer"
	"loupe/pkg/packages"
	"loupe/pkg/vulnlib"
	"strings"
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
	log.Print(config.Green("Begin to scan the layer"))
	err := ps.VulnDB.Init()
	if err != nil {
		log.Printf("failed to fetch database")
		return err
	}
	defer ps.VulnDB.DB.Close()

	return nil
}

func (ps *Scanner) checkPackageVersion(ctx context.Context, packs []*packages.Package, os string) error {
	packVuln := []*vulnComponent{}
	os = strings.ToLower(os)

	if os == "centos" || os == "rhel" {
		for _, p := range packs {

			rows, err := ps.VulnDB.QueryVulnByName(strings.ToLower(p.Name))
			if err != nil {
				continue
			}

			if vs, vuln := compareRpmVersion(rows, p.Version, "System", []string{"*"}); vuln {
				for _, v := range vs {
					v.Name = p.Name
				}

				sortSeverity(vs)
				packVuln = append(packVuln, vs...)
			}
		}

		ps.Vulns = append(ps.Vulns, packVuln...)

		return nil
	}

	for _, p := range packs {
		rows, err := ps.VulnDB.QueryVulnByName(strings.ToLower(p.Name))
		if err != nil {
			continue
		}

		if vs, vuln := compareVersion(rows, p.Version, "System", []string{"*"}); vuln {
			for _, v := range vs {
				v.Name = p.Name
			}

			sortSeverity(vs)
			packVuln = append(packVuln, vs...)
		}
	}

	ps.Vulns = append(ps.Vulns, packVuln...)

	return nil
}
