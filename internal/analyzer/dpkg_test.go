package analyzer

import (
	"testing"
)

func TestDebianAnalyzer_ParsesDpkgStatus(t *testing.T) {
	fs := newMemFSView().WithFile("/var/lib/dpkg/status", []byte(
		"Package: bash\n"+
			"Version: 5.2.15-2+b2\n"+
			"Architecture: amd64\n"+
			"Source: bash\n"+
			"\n"+
			"Package: curl\n"+
			"Version: 7.88.1-10\n"+
			"Architecture: amd64\n"+
			"\n",
	))

	a, err := NewDebianAnalyzer(fs)
	if err != nil {
		t.Fatalf("new analyzer: %v", err)
	}
	res, err := a.Analyze()
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if len(res.Packages) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(res.Packages))
	}
	if res.Packages[1].Name != "curl" || res.Packages[1].Version != "7.88.1-10" {
		t.Fatalf("unexpected second package: %+v", res.Packages[1])
	}
}
