package report

import (
	"encoding/json"
	"io"
	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

type JSONInvReport struct {
	inv *inventory.Inventory
}

func NewJSONInvReport(inv *inventory.Inventory) *JSONInvReport {
	return &JSONInvReport{
		inv: inv,
	}
}

func (j *JSONInvReport) Render(w io.Writer) error {
	return json.NewEncoder(w).Encode(j.inv)
}

type JSONVulnReport struct {
	inv   *inventory.Inventory
	vulns []vulndb.MatchedVuln
}

func NewJSONVulnReport(inv *inventory.Inventory, vulns []vulndb.MatchedVuln) *JSONVulnReport {
	return &JSONVulnReport{
		inv:   inv,
		vulns: vulns,
	}
}

func (j *JSONVulnReport) Render(w io.Writer) error {
	vr := BuildVulnReport(j.inv, j.vulns)
	return json.NewEncoder(w).Encode(vr)
}
