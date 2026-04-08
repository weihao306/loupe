package report

import (
	"fmt"
	"io"
	"loupe/common"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

type Reporter interface {
	InvRender(w io.Writer) error
	VulnRender(w io.Writer) error
}

type Args struct {
	Inv   *inventory.Inventory
	Vulns []vulndb.MatchedVuln
}

func NewReporter(oType string, args Args) (Reporter, error) {
	switch oType {
	case common.ReportFormatJSON:
		return NewJSONReport(args), nil
	case common.ReportFormatTable:
		return NewTableReport(args), nil
	default:
		return nil, fmt.Errorf("unsupported report format: %s", oType)
	}
}

// BuildVulnReport 将 inventory 与匹配到的漏洞归一化为 VulnReport 结构，供 JSON / table 等多种渲染器复用。
func BuildVulnReport(inv *inventory.Inventory, vulns []vulndb.MatchedVuln) VulnReport {
	vr := VulnReport{}
	vr.OS = OSView{
		Family:  inv.OS.ID,
		Name:    inv.OS.Name,
		Version: inv.OS.Version,
	}

	// 基于 inventory 中的包初始化包视图
	pkgs := make([]PackageVulns, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		pkgs = append(pkgs, PackageVulns{
			Name:       p.Name,
			Version:    p.Version,
			Type:       p.Type,
			Source:     p.Source,
			Vulnerable: false,
			Vulns:      nil,
		})
	}

	// 构建包索引，便于将 MatchedVuln 归并到对应包
	index := make(map[string]int, len(pkgs))
	for i, p := range pkgs {
		index[p.Name] = i
	}

	if len(vulns) > 0 {
		for _, mv := range vulns {
			if idx, ok := index[mv.AffectedPackage.PackageName]; ok {
				entry := VulnEntry{
					ID:              mv.Vulnerability.ID,
					Source:          mv.Vulnerability.Source,
					Summary:         mv.Vulnerability.Summary,
					Detail:          mv.Vulnerability.Detail,
					Severity:        mv.Vulnerability.Severity,
					CWE:             mv.Vulnerability.CWE,
					References:      mv.Vulnerability.References,
					VulnPublishedAt: mv.Vulnerability.VulnPublishedAt,
					VulnUpdatedAt:   mv.Vulnerability.VulnUpdatedAt,
				}
				pk := &pkgs[idx]
				pk.Vulns = append(pk.Vulns, entry)
				pk.Vulnerable = true
			}
		}
	}

	vr.Packages = pkgs

	// 填充 OS 统计字段
	totalPkgs := len(vr.Packages)
	totalVulns := 0
	for _, pkg := range vr.Packages {
		totalVulns += len(pkg.Vulns)
	}
	vr.OS.PackageSize = totalPkgs
	vr.OS.VulnSize = totalVulns

	return vr
}
