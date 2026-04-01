package report

import (
	"encoding/json"
	"io"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

type JSONReport struct {
	inv   *inventory.Inventory
	vulns []vulndb.MatchedVuln
}

func NewJSONReport(args Args) *JSONReport {
	return &JSONReport{
		inv:   args.Inv,
		vulns: args.Vulns,
	}
}

func (j *JSONReport) InvRender(w io.Writer) error {
	return json.NewEncoder(w).Encode(j.inv)
}

func (j *JSONReport) VulnRender(w io.Writer) error {
	vr := BuildVulnReport(j.inv, j.vulns)
	return json.NewEncoder(w).Encode(vr)
}
