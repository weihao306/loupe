package analyzer

import "testing"

func TestAlpineAnalyzer_ParsesInstalledDB(t *testing.T) {
	fs := newMemFSView().WithFile("/lib/apk/db/installed", []byte(
		"C:Q1\n"+
			"P:busybox\n"+
			"V:1.36.1-r0\n"+
			"A:x86_64\n"+
			"o:alpine\n"+
			"\n"+
			"P:curl\n"+
			"V:8.0.0-r1\n"+
			"A:x86_64\n"+
			"o:alpine\n"+
			"\n",
	))

	a, err := NewAlpineAnalyzer(fs)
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
	if res.Packages[0].Name != "busybox" || res.Packages[0].Version != "1.36.1-r0" {
		t.Fatalf("unexpected first package: %+v", res.Packages[0])
	}
}
