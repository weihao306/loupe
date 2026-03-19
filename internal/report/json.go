package report

import (
	"encoding/json"
	"io"
	"loupe/internal/inventory"
)

type JSONReport struct {
	inv inventory.Inventory
}

func NewJSONReport(inv *inventory.Inventory) *JSONReport {
	return &JSONReport{
		inv: *inv,
	}
}

func (j *JSONReport) Render(w io.Writer) error {
	return json.NewEncoder(w).Encode(j.inv)
}
