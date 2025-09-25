package vulnscan

import (
	"context"
	"log"
	"loupe/config"
	"loupe/pkg/layer"
	"loupe/pkg/packages"
	"loupe/pkg/vulnlib"
	"slices"
	"sort"
	"strings"

	version "github.com/hashicorp/go-version"
	rpmversion "github.com/knqyf263/go-rpm-version"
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

	err = ps.checkPackageVersion(ctx, p.Packs, p.OsRelease.OID)
	if err != nil {
		log.Printf("failed to check package's version")
	}

	err = ps.checkPythonModule(ctx, p.PythonPacks, m)
	if err != nil {
		log.Printf("failed to check python module")
	}

	return nil
}

func (ps *Scanner) checkPackageVersion(ctx context.Context, packs []*packages.Package, os string) error {
	packVuln := []*vulnComponent{}
	os = strings.ToLower(os)

	if slices.Contains(config.RPM_OSID, os) {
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

func (ps *Scanner) checkPythonModule(ctx context.Context, pys []*packages.Python, m *layer.Manifest) error {

	return nil
}

func compareRpmVersion(rows []*vulnlib.DBRow, cv, ty string, cp []string) ([]*vulnComponent, bool) {

	var isVulnerable = false
	vulns := []*vulnComponent{}

	for _, row := range rows {

		// Skip same name which from different component
		skip := true
		for _, c := range cp {
			if c == row.Component {
				skip = false
			}
		}

		if skip {
			continue
		}

		currentVersion := rpmversion.NewVersion(cv)

		if row.MaxVersion == "*" {
			continue
		}

		if strings.Contains(row.MaxVersion, "=") {
			vulnMaxVersion := rpmversion.NewVersion(row.MaxVersion[1:])

			if strings.Contains(row.MinVersion, "=") {
				vulnMinVersion := rpmversion.NewVersion(row.MinVersion[1:])

				if currentVersion.Compare(vulnMaxVersion) <= 0 &&
					currentVersion.Compare(vulnMinVersion) >= 0 {
					vuln := getInfo(row, currentVersion.Version(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}

			} else {
				vulnMinVersion := rpmversion.NewVersion(row.MinVersion)

				if currentVersion.Compare(vulnMaxVersion) <= 0 &&
					currentVersion.Compare(vulnMinVersion) > 0 {
					vuln := getInfo(row, currentVersion.Version(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}
			}

		} else {
			vulnMaxVersion := rpmversion.NewVersion(row.MaxVersion)

			if strings.Contains(row.MinVersion, "=") {
				vulnMinVersion := rpmversion.NewVersion(row.MinVersion[1:])

				if currentVersion.Compare(vulnMaxVersion) < 0 &&
					currentVersion.Compare(vulnMinVersion) >= 0 {
					vuln := getInfo(row, currentVersion.String(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}

			} else {
				vulnMinVersion := rpmversion.NewVersion(row.MinVersion)

				if currentVersion.Compare(vulnMaxVersion) < 0 &&
					currentVersion.Compare(vulnMinVersion) > 0 {
					vuln := getInfo(row, currentVersion.String(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}
			}
		}
	}

	return vulns, isVulnerable
}

func getInfo(row *vulnlib.DBRow, version, packType string) *vulnComponent {
	vuln := &vulnComponent{
		Level:          row.Level,
		CVEID:          row.CVEID,
		Desc:           row.Description,
		PublishDate:    row.PublishDate,
		Score:          row.Score,
		CurrentVersion: version,
		Type:           packType,
	}

	if strings.HasPrefix(row.MaxVersion, "=") {
		vuln.VulnerableVersion = "<=" + row.MaxVersion[1:]
	} else {
		vuln.VulnerableVersion = "<" + row.MaxVersion
	}

	return vuln
}

func compareVersion(rows []*vulnlib.DBRow, cv, ty string, cp []string) ([]*vulnComponent, bool) {

	var isVulnerable = false
	vulns := []*vulnComponent{}

	for _, row := range rows {

		// Skip same name which from different component
		skip := true
		for _, c := range cp {
			if c == row.Component {
				skip = false
			}
		}

		if skip {
			continue
		}

		currentVersion, err := version.NewVersion(cv)
		if err != nil {
			continue
		}

		if row.MaxVersion == "*" {
			continue
		}

		if strings.Contains(row.MaxVersion, "=") {
			vulnMaxVersion, err := version.NewVersion(row.MaxVersion[1:])
			if err != nil {
				continue
			}
			if strings.Contains(row.MinVersion, "=") {
				vulnMinVersion, err := version.NewVersion(row.MinVersion[1:])
				if err != nil {
					continue
				}
				if currentVersion.Compare(vulnMaxVersion) <= 0 &&
					currentVersion.Compare(vulnMinVersion) >= 0 {
					vuln := getInfo(row, currentVersion.String(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}

			} else {
				vulnMinVersion, err := version.NewVersion(row.MinVersion)
				if err != nil {
					continue
				}
				if currentVersion.Compare(vulnMaxVersion) <= 0 &&
					currentVersion.Compare(vulnMinVersion) > 0 {
					vuln := getInfo(row, currentVersion.String(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}
			}

		} else {
			vulnMaxVersion, err := version.NewVersion(row.MaxVersion)
			if err != nil {
				continue
			}
			if strings.Contains(row.MinVersion, "=") {
				vulnMinVersion, err := version.NewVersion(row.MinVersion[1:])
				if err != nil {
					continue
				}
				if currentVersion.Compare(vulnMaxVersion) < 0 &&
					currentVersion.Compare(vulnMinVersion) >= 0 {
					vuln := getInfo(row, currentVersion.String(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}

			} else {
				vulnMinVersion, err := version.NewVersion(row.MinVersion)
				if err != nil {
					continue
				}
				if currentVersion.Compare(vulnMaxVersion) < 0 &&
					currentVersion.Compare(vulnMinVersion) > 0 {
					vuln := getInfo(row, currentVersion.String(), ty)
					vulns = append(vulns, vuln)

					isVulnerable = true
				}
			}
		}
	}

	return vulns, isVulnerable
}

func sortSeverity(vulnComponents []*vulnComponent) {
	sort.Slice(vulnComponents, func(i, j int) bool {
		return config.SeverityMap[strings.ToLower(vulnComponents[i].Level)] > config.SeverityMap[strings.ToLower(vulnComponents[j].Level)]
	})
}
