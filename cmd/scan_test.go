package cmd

import "testing"

func TestScanCmd_TarRequiresInput(t *testing.T) {
	// 重置全局变量，避免测试间相互污染
	imageTarFile = ""
	imageSource = "tar"
	imageRef = ""
	runtimeSocket = ""
	reportFormat = "table"
	dbPath = "vuln.db"

	c := scanCmd()
	// 不提供 -i/--input
	if err := c.Execute(); err == nil {
		t.Fatalf("expected error")
	}
}

func TestScanCmd_DockerRequiresImage(t *testing.T) {
	imageTarFile = ""
	imageSource = "docker"
	imageRef = ""
	runtimeSocket = ""
	reportFormat = "table"
	dbPath = "vuln.db"

	c := scanCmd()
	if err := c.Execute(); err == nil {
		t.Fatalf("expected error")
	}
}
