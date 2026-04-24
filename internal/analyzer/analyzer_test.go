package analyzer

import (
	"strings"
	"testing"

	"loupe/common"
)

func TestParseOSReleaseLine(t *testing.T) {
	info := map[string]string{}

	// ignore comment/blank
	if err := parseOSReleaseLine("# comment", info); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if err := parseOSReleaseLine("   ", info); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}

	// quoted values
	if err := parseOSReleaseLine(`NAME="Alpine Linux"`, info); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got := info["NAME"]; got != "Alpine Linux" {
		t.Fatalf("expected NAME=Alpine Linux, got %q", got)
	}

	// single quotes
	if err := parseOSReleaseLine("ID='alpine'", info); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got := info["ID"]; got != "alpine" {
		t.Fatalf("expected ID=alpine, got %q", got)
	}

	// invalid line
	if err := parseOSReleaseLine("NO_EQUAL", info); err == nil {
		t.Fatalf("expected error")
	}
}

func TestDetectOS_Success(t *testing.T) {
	fs := newMemFSView().WithFile("/etc/os-release", []byte(strings.Join([]string{
		"NAME=Alpine",
		"ID=alpine",
		"VERSION_ID=3.18",
		"PRETTY_NAME=Alpine 3.18",
		"",
	}, "\n")))

	osr, err := DetectOS(fs)
	if err != nil {
		t.Fatalf("DetectOS: %v", err)
	}
	if osr.ID != common.OSAlpine {
		t.Fatalf("expected %s, got %s", common.OSAlpine, osr.ID)
	}
	if osr.VersionID != "3.18" {
		t.Fatalf("unexpected version: %s", osr.VersionID)
	}
}

func TestDetectOS_MissingFile(t *testing.T) {
	fs := newMemFSView()
	if _, err := DetectOS(fs); err == nil {
		t.Fatalf("expected error")
	}
}

func TestNewAnalyzerFactory_Dispatch(t *testing.T) {
	fs := newMemFSView()

	// alpine
	a, err := NewAnalyzerFactory(&OSResult{ID: common.OSAlpine}, fs)
	if err != nil {
		t.Fatalf("alpine: %v", err)
	}
	if _, ok := a.(*AlpineAnalyzer); !ok {
		t.Fatalf("expected *AlpineAnalyzer, got %T", a)
	}

	// debian
	a, err = NewAnalyzerFactory(&OSResult{ID: common.OSDebian}, fs)
	if err != nil {
		t.Fatalf("debian: %v", err)
	}
	if _, ok := a.(*DebianAnalyzer); !ok {
		t.Fatalf("expected *DebianAnalyzer, got %T", a)
	}

	// ubuntu
	a, err = NewAnalyzerFactory(&OSResult{ID: common.OSUbuntu}, fs)
	if err != nil {
		t.Fatalf("ubuntu: %v", err)
	}
	if _, ok := a.(*UbuntuAnalyzer); !ok {
		t.Fatalf("expected *UbuntuAnalyzer, got %T", a)
	}
}

func TestNewAnalyzerFactory_UnsupportedOS(t *testing.T) {
	fs := newMemFSView()
	if _, err := NewAnalyzerFactory(&OSResult{ID: "solaris"}, fs); err == nil {
		t.Fatalf("expected error")
	}
}
