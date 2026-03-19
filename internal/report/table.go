package report

import (
	"fmt"
	"io"
	"loupe/internal/inventory"
	"text/tabwriter"
)

type TableReport struct {
	inv inventory.Inventory
}

func NewTableReport(inv *inventory.Inventory) *TableReport {
	return &TableReport{
		inv: *inv,
	}
}

func (t *TableReport) Render(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 8, 4, ' ', 0)

	fmt.Println(">>> OS Information:")
	fmt.Fprintln(w, "Field\tValue")
	fmt.Fprintln(w, "-----\t-----")
	printField := func(label, val string) {
		if val == "" {
			val = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\n", label, val)
	}
	printField("Name", t.inv.OS.Name)
	printField("Version", t.inv.OS.Version)
	printField("ID", t.inv.OS.ID)
	printField("Family", t.inv.OS.Family)
	printField("IDLike", t.inv.OS.IDLike)
	printField("Pretty", t.inv.OS.Pretty)
	tw.Flush()

	tw = tabwriter.NewWriter(w, 0, 8, 4, ' ', 0)
	fmt.Println("\n>>> Packages List:")
	fmt.Fprintln(tw, "Name\tVersion\tArch\tType\tSource\tLayer ID")
	fmt.Fprintln(tw, "----\t-------\t----\t----\t------\t--------")
	for _, pkg := range t.inv.Packages {
		layerID := pkg.LayerID
		if layerID == "" {
			layerID = "-"
		}
		source := pkg.Source
		if source == "" {
			source = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			pkg.Name, pkg.Version, pkg.Arch, pkg.Type, source, layerID)
	}
	tw.Flush()

	return nil
}
