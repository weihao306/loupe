package integration

import "testing"

// 该文件不带 build tag，用于避免在未开启 -tags=integration 时
// 运行/加载 loupe/integration 包出现 “build constraints exclude all Go files”。
//
// 实际的集成测试文件都使用：//go:build integration
func TestIntegrationTagNotEnabled(t *testing.T) {
	t.Skip("integration tests are disabled; run with: go test -tags=integration ./...")
}
