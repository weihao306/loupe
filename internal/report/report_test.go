package report

import (
	"testing"
	"time"

	"loupe/internal/inventory"
	"loupe/internal/vulndb"
)

func TestBuildVulnReport_BasicMergeAndCounts(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OS{ID: "debian", Name: "Debian GNU/Linux", Version: "12"},
		Packages: []inventory.Package{
			{Name: "openssl", Version: "1.0", Type: "deb", Source: "debian"},
			{Name: "curl", Version: "8.0", Type: "deb", Source: "debian"},
		},
	}

	published := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	updated := time.Date(2024, 2, 2, 3, 4, 5, 0, time.UTC)

	vulns := []vulndb.MatchedVuln{
		{
			AffectedPackage: vulndb.AffectedPackage{PackageName: "openssl"},
			Vulnerability:   vulndb.Vulnerability{ID: "CVE-2024-0001", Severity: "HIGH", Summary: "x", VulnPublishedAt: published, VulnUpdatedAt: updated},
		},
		// unknown package should be ignored
		{
			AffectedPackage: vulndb.AffectedPackage{PackageName: "does-not-exist"},
			Vulnerability:   vulndb.Vulnerability{ID: "CVE-2024-0002", Severity: "LOW"},
		},
	}

	vr := BuildVulnReport(inv, vulns)
	if vr.OS.PackageSize != 2 {
		t.Fatalf("expected PackageSize=2, got %d", vr.OS.PackageSize)
	}
	if vr.OS.VulnSize != 1 {
		t.Fatalf("expected VulnSize=1, got %d", vr.OS.VulnSize)
	}

	// find openssl entry
	var openssl *PackageVulns
	for i := range vr.Packages {
		if vr.Packages[i].Name == "openssl" {
			openssl = &vr.Packages[i]
			break
		}
	}
	if openssl == nil {
		t.Fatalf("expected openssl to exist")
	}
	if !openssl.Vulnerable {
		t.Fatalf("expected openssl to be vulnerable")
	}
	if len(openssl.Vulns) != 1 {
		t.Fatalf("expected openssl vulns=1, got %d", len(openssl.Vulns))
	}
	if openssl.Vulns[0].ID != "CVE-2024-0001" {
		t.Fatalf("unexpected vuln id: %s", openssl.Vulns[0].ID)
	}
}
