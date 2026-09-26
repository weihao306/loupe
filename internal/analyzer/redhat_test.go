package analyzer

import "testing"

func TestRPMAnalyzer_RpmdbNotFound(t *testing.T) {
	fs := newMemFSView()
	a, err := NewRedHatAnalyzer(fs)
	if err != nil {
		t.Fatalf("new redhat analyzer: %v", err)
	}
	res, err := a.Analyze()
	if err == nil {
		t.Fatalf("expected error")
	}
	if res == nil {
		t.Fatalf("expected non-nil result")
	}
	if len(res.Packages) != 0 {
		t.Fatalf("expected empty packages, got %d", len(res.Packages))
	}
}
