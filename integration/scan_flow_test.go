//go:build integration

package integration

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"loupe/common"
	"loupe/internal/app"
	"loupe/internal/logger"
	"loupe/internal/vulndb"
)

func TestScanService_TarMode_WithTempDB_MatchOneCVE(t *testing.T) {
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "img.tar")
	dbPath := filepath.Join(dir, "vuln.db")

	// ScanService 内部会打日志；测试中需要先初始化 logger，避免 defaultLogger 为 nil。
	if err := logger.Init(logger.Config{Debug: true, LogFile: filepath.Join(dir, "loupe-test.log")}); err != nil {
		t.Fatalf("init logger: %v", err)
	}

	// 1) 准备最小 image tar（alpine + busybox）
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	writeTarFile2(t, ltw, "etc/os-release", []byte("NAME=Alpine\nID=alpine\nVERSION_ID=3.18\nPRETTY_NAME=Alpine\n"))
	writeTarFile2(t, ltw, "lib/apk/db/installed", []byte("P:busybox\nV:1.36.1-r0\nA:x86_64\no:alpine\n\n"))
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

	// 2) 准备临时 sqlite 并写入最小 vuln 数据
	db, err := vulndb.Open(dbPath, "")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := db.GetOrm().WithContext(ctx).Create(&vulndb.Vulnerability{ID: "CVE-TEST-1", Source: "test", Severity: "HIGH", Summary: "busybox vuln"}).Error; err != nil {
		t.Fatalf("insert vuln: %v", err)
	}
	if err := db.GetOrm().WithContext(ctx).Create(&vulndb.AffectedPackage{
		VulnID:            "CVE-TEST-1",
		PackageName:       "busybox",
		Ecosystem:         "apk",
		VersionConstraint: "=1.36.1-r0",
		OSFamily:          common.OSAlpine,
		OSVersion:         "v3.18",
	}).Error; err != nil {
		t.Fatalf("insert affected: %v", err)
	}

	// 3) 跑 ScanService，并捕获 JSON 输出
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	defer func() { os.Stdout = old }()

	svc := app.NewScanService()
	err = svc.Scan(&app.ScanRequest{
		ImageTarFile:    tarPath,
		DBPath:          dbPath,
		ReportFormat:    common.ReportFormatJSON,
		ImageSourceType: common.ImageSourceTypeTar,
	})
	_ = w.Close()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	out, _ := io.ReadAll(r)
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("stdout should be json, got err=%v, out=%s", err, string(out))
	}

	// 4) 断言至少命中一个 CVE
	osView, ok := decoded["os"].(map[string]any)
	if !ok {
		t.Fatalf("missing os in report: %s", string(out))
	}
	if n, _ := osView["vuln_count"].(float64); n < 1 {
		t.Fatalf("expected vuln_count>=1, got %v, out=%s", osView["vuln_count"], string(out))
	}

	pkgs, ok := decoded["packages"].([]any)
	if !ok || len(pkgs) == 0 {
		t.Fatalf("missing packages in report: %s", string(out))
	}
	first, _ := pkgs[0].(map[string]any)
	vulns, _ := first["vulns"].([]any)
	if len(vulns) == 0 {
		t.Fatalf("expected at least 1 vuln, out=%s", string(out))
	}
	v0, _ := vulns[0].(map[string]any)
	if v0["id"] != "CVE-TEST-1" {
		t.Fatalf("expected CVE-TEST-1, got %v, out=%s", v0["id"], string(out))
	}
}

func writeTarFile2(t *testing.T, tw *tar.Writer, name string, content []byte) {
	t.Helper()
	h := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
	if err := tw.WriteHeader(h); err != nil {
		t.Fatalf("write header %s: %v", name, err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("write content %s: %v", name, err)
	}
}
