package report

import (
	"fmt"
	"io"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
	"text/tabwriter"
)

type TableReport struct {
	inv   *inventory.Inventory
	vulns []vulndb.MatchedVuln
}

func NewTableReport(args Args) *TableReport {
	return &TableReport{
		inv:   args.Inv,
		vulns: args.Vulns,
	}
}

func (t *TableReport) InvRender(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 8, 4, ' ', 0)

	fmt.Fprintln(w, ">>> OS Information:")
	fmt.Fprintln(tw, "Field\tValue")
	fmt.Fprintln(tw, "-----\t-----")
	printField := func(label, val string) {
		if val == "" {
			val = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\n", label, val)
	}
	printField("Name", t.inv.OS.Name)
	printField("Version", t.inv.OS.Version)
	printField("ID", t.inv.OS.ID)
	printField("Pretty", t.inv.OS.Pretty)
	tw.Flush()

	tw = tabwriter.NewWriter(w, 0, 8, 4, ' ', 0)
	fmt.Fprintln(w, "\n>>> Packages List:")
	fmt.Fprintln(tw, "Name\tVersion\tArch\tType\tSource")
	fmt.Fprintln(tw, "----\t-------\t----\t----\t------")
	for _, pkg := range t.inv.Packages {
		layerID := pkg.LayerID
		if layerID == "" {
			layerID = "-"
		}
		source := pkg.Source
		if source == "" {
			source = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			pkg.Name, pkg.Version, pkg.Arch, pkg.Type, source)
	}
	tw.Flush()

	return nil
}

func (t *TableReport) VulnRender(w io.Writer) error {
	vr := BuildVulnReport(t.inv, t.vulns)
	tw := tabwriter.NewWriter(w, 0, 8, 4, ' ', 0)

	fmt.Fprintln(w, ">>> OS Information:")
	fmt.Fprintln(tw, "Field\tValue")
	fmt.Fprintln(tw, "-----\t-----")
	printField := func(label, val string) {
		if val == "" {
			val = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\n", label, val)
	}
	os := vr.OS
	printField("Family", os.Family)
	printField("Name", os.Name)
	printField("Version", os.Version)
	printField("Packages", fmt.Sprintf("%d", os.PackageSize))
	printField("Vulns", fmt.Sprintf("%d", os.VulnSize))

	tw.Flush()

	// 包与漏洞表
	fmt.Fprintln(w, "\n>>> Vulnerable Packages:")
	tw = tabwriter.NewWriter(w, 0, 8, 4, ' ', 0)
	fmt.Fprintln(tw, "Name\tVersion\tType\tSource\tVulnerable\tVuln ID\tSeverity\tSummary")
	fmt.Fprintln(tw, "----\t-------\t----\t------\t----------\t-------\t--------\t-------")
	for _, pkg := range vr.Packages {
		vFlag := "no"
		if pkg.Vulnerable {
			vFlag = "yes"
		}
		if len(pkg.Vulns) == 0 {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t-\t-\t-\n",
				pkg.Name, pkg.Version, pkg.Type, pkg.Source, vFlag)
			continue
		}
		for i, v := range pkg.Vulns {
			id := v.ID
			sev := v.Severity
			sum := v.Summary
			if id == "" {
				id = "-"
			}
			if sev == "" {
				sev = "-"
			}
			if sum == "" {
				sum = "-"
			}
			// 第一行带包信息，后续行只展示漏洞
			if i == 0 {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					pkg.Name, pkg.Version, pkg.Type, pkg.Source, vFlag, id, sev, sum)
			} else {
				fmt.Fprintf(tw, "\t\t\t\t\t%s\t%s\t%s\n", id, sev, sum)
			}
		}
	}
	tw.Flush()

	return nil
}
