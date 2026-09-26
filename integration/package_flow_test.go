//go:build integration

package integration

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"loupe/common"
	"loupe/internal/app"
	"loupe/internal/logger"
)

func TestPackagesService_TarMode_JSONContainsBusybox(t *testing.T) {
	dir := t.TempDir()
	if err := logger.Init(logger.Config{Debug: true, LogFile: filepath.Join(dir, "loupe-test.log")}); err != nil {
		t.Fatalf("init logger: %v", err)
	}

	tarPath := filepath.Join(dir, "img.tar")
	writeMinimalAlpineImageTar(t, tarPath, "busybox", "1.36.1-r0")

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	defer func() { os.Stdout = old }()

	svc := app.NewPackagesService()
	if err := svc.Run(&app.PackagesRequest{
		ImageSourceType: common.ImageSourceTypeTar,
		ImageTarFile:    tarPath,
		ReportFormat:    common.ReportFormatJSON,
	}); err != nil {
		_ = w.Close()
		t.Fatalf("packages: %v", err)
	}
	_ = w.Close()
	out, _ := io.ReadAll(r)

	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("stdout should be json, got err=%v, out=%s", err, string(out))
	}

	pkgs, ok := decoded["packages"].([]any)
	if !ok || len(pkgs) == 0 {
		t.Fatalf("missing packages in inventory json: %s", string(out))
	}
	found := false
	for _, it := range pkgs {
		m, _ := it.(map[string]any)
		if m["name"] == "busybox" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected busybox in inventory, out=%s", string(out))
	}
}

func writeMinimalAlpineImageTar(t *testing.T, tarPath, pkgName, pkgVersion string) {
	t.Helper()

	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	writeTarFile2(t, ltw, "etc/os-release", []byte("NAME=Alpine\nID=alpine\nVERSION_ID=3.18\nPRETTY_NAME=Alpine\n"))
	writeTarFile2(t, ltw, "lib/apk/db/installed", []byte("P:"+pkgName+"\nV:"+pkgVersion+"\nA:x86_64\no:alpine\n\n"))
	if err := ltw.Close(); err != nil {
		t.Fatalf("close layer tar: %v", err)
	}

	configName := "config.json"
	layerName := "layer/layer.tar"
	manifest := "[{\"Config\":\"" + configName + "\",\"RepoTags\":[\"test:latest\"],\"Layers\":[\"" + layerName + "\"]}]"

	var img bytes.Buffer
	tw := tar.NewWriter(&img)
	writeTarFile2(t, tw, "manifest.json", []byte(manifest))
	writeTarFile2(t, tw, configName, []byte(`{"architecture":"amd64","os":"linux"}`))
	writeTarFile2(t, tw, layerName, layerBuf.Bytes())
	if err := tw.Close(); err != nil {
		t.Fatalf("close image tar: %v", err)
	}
	if err := os.WriteFile(tarPath, img.Bytes(), 0o644); err != nil {
		t.Fatalf("write tar: %v", err)
	}
}
