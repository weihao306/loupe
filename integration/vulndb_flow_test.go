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

func TestVulnDBFlow_InitFetchSkipDownload_ThenScanDebian(t *testing.T) {
	dir := t.TempDir()
	if err := logger.Init(logger.Config{Debug: true, LogFile: filepath.Join(dir, "loupe-test.log")}); err != nil {
		t.Fatalf("init logger: %v", err)
	}

	// 在临时目录下模拟 data/debian/debian-security-tracker.json，避免污染仓库 data。
	oldWd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(oldWd) }()

	// 1) 准备最小 Debian security-tracker JSON（只包含一个包+一个 CVE）
	localDebianDir := filepath.Join(dir, "data", "debian")
	if err := os.MkdirAll(localDebianDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	trackerPath := filepath.Join(localDebianDir, "debian-security-tracker.json")
	tracker := map[string]any{
		"bash": map[string]any{
			"CVE-TEST-DB": map[string]any{
				"description": "test",
				"scope":       "remote",
				"releases": map[string]any{
					"bookworm": map[string]any{
						"status":        "resolved",
						"repositories":  map[string]any{"bookworm": "5.2.15-2+b2"},
						"fixed_version": "5.2.15-2+b2",
						"urgency":       "low",
					},
				},
			},
		},
	}
	b, _ := json.Marshal(tracker)
	if err := os.WriteFile(trackerPath, b, 0o644); err != nil {
		t.Fatalf("write tracker json: %v", err)
	}

	// 2) 准备 image tar（Debian + bash 低版本，使其 < fixed_version）
	tarPath := filepath.Join(dir, "img.tar")
	writeMinimalDebianImageTar(t, tarPath)

	// 3) 初始化 DB + 写入 1 条 Vulnerability 以满足 ScanService.Validate
	dbPath := filepath.Join(dir, "vuln.db")
	ctx := context.Background()
	vsvc := app.NewVulnDBService()
	if err := vsvc.Init(ctx, &app.VulnDBRequest{DBPath: dbPath}); err != nil {
		t.Fatalf("vulndb init: %v", err)
	}
	db, err := vulndb.Open(dbPath, "")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	// 插入漏洞元数据，否则 ScanService.Validate 会报“no vulnerability records”
	if err := db.GetOrm().WithContext(ctx).Create(&vulndb.Vulnerability{ID: "CVE-TEST-DB", Source: "test", Severity: "HIGH", Summary: "bash vuln"}).Error; err != nil {
		t.Fatalf("insert vuln: %v", err)
	}

	// 4) 执行 Fetch（skip-download=true，从本地 data/debian 解析入库 affected_packages）
	if err := vsvc.Fetch(ctx, &app.VulnDBRequest{DataSource: common.VulnSourceDebian, DBPath: dbPath, SkipDownloads: true}); err != nil {
		t.Fatalf("vulndb fetch: %v", err)
	}

	// 5) 扫描并断言命中 CVE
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
	pkgs, _ := decoded["packages"].([]any)
	if len(pkgs) == 0 {
		t.Fatalf("missing packages in report: %s", string(out))
	}
	first, _ := pkgs[0].(map[string]any)
	vulns, _ := first["vulns"].([]any)
	if len(vulns) == 0 {
		t.Fatalf("expected at least 1 vuln, out=%s", string(out))
	}
	v0, _ := vulns[0].(map[string]any)
	if v0["id"] != "CVE-TEST-DB" {
		t.Fatalf("expected CVE-TEST-DB, got %v, out=%s", v0["id"], string(out))
	}
}

func writeMinimalDebianImageTar(t *testing.T, tarPath string) {
	t.Helper()

	// Debian analyzer 只读 /etc/os-release + /var/lib/dpkg/status
	osRelease := "NAME=Debian GNU/Linux\nID=debian\nVERSION_ID=12\nPRETTY_NAME=Debian 12\n"
	status := "Package: bash\nVersion: 5.2.0-0\nArchitecture: amd64\n\n"

	// 使用同样的 docker-save 布局生成 tar
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	writeTarFile2(t, ltw, "etc/os-release", []byte(osRelease))
	writeTarFile2(t, ltw, "var/lib/dpkg/status", []byte(status))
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
