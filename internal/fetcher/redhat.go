package fetcher

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"loupe/common"
	"loupe/internal/fetcher/metadata"
	"loupe/internal/vulndb"
)

// RedhatFetcher 负责从 Red Hat CSAF VEX 源下载最新的 tar.zst 包并在本地暴露文件路径。
//
// 数据源索引文件（archive_latest.txt）示例：
//   https://security.access.redhat.com/data/csaf/v2/vex/archive_latest.txt
// 其中每一行是一个最新归档文件名，例如：
//   csaf_vex_2026-04-11.tar.zst
// 对应 tarball 下载地址为：
//   https://security.access.redhat.com/data/csaf/v2/vex/<fileName>
//
// Fetch 流程：
//   1) 若 SkipDownloads=false，则先从 IndexURL 获取最新文件名，并下载到 LocalDir；
//   2) 在 LocalDir 中查找所有 .tar.zst 文件，并以 RawAdvisory 形式返回本地文件路径。
//      实际解压与解析由上层解析器负责。
//
// 元数据持久化：
//   - 使用 MetaStore 记录最新文件名与下载时间，Source 使用 common.VulnSourceRedhat。
//   - FeedName 采用归档文件名，例如 "csaf_vex_2026-04-11.tar.zst"。

type RedhatFetcher struct {
	// IndexURL 为最新归档索引文件地址，默认为：
	//   https://security.access.redhat.com/data/csaf/v2/vex/archive_latest.txt
	IndexURL string

	// BaseURL 为归档文件下载基础地址，末尾必须带斜杠。
	//   https://security.access.redhat.com/data/csaf/v2/vex/
	BaseURL string

	// LocalDir 为本地存放 CSAF VEX tar.zst 文件的目录，默认：./data/redhat
	LocalDir string

	// Client 为 HTTP 客户端，若为空则使用 http.DefaultClient。
	Client *http.Client

	// MaxRetries 为下载失败时的最大重试次数（不含首次）。<=0 时使用默认值 3。
	MaxRetries int

	// BaseDelay 为重试等待时间基数，实际等待为 BaseDelay * 2^(n-1)。<=0 时使用 2 秒。
	BaseDelay time.Duration

	// MetaStore 用于持久化最新归档文件的元数据（文件名、下载时间等）。
	MetaStore *metadata.MetaStore

	Options Options
}

// NewRedhatFetcher 创建一个 RedhatFetcher，使用 Red Hat 官方 CSAF VEX 源并写入 ./data/redhat。
func NewRedhatFetcher(opts Options, db *vulndb.DB) *RedhatFetcher {
	return &RedhatFetcher{
		IndexURL:   "https://security.access.redhat.com/data/csaf/v2/vex/archive_latest.txt",
		BaseURL:    "https://security.access.redhat.com/data/csaf/v2/vex/",
		LocalDir:   "./data/redhat",
		Client:     http.DefaultClient,
		MaxRetries: 3,
		BaseDelay:  2 * time.Second,
		MetaStore:  metadata.NewMetaStore(db),
		Options:    opts,
	}
}

// doDownloadWithRetry 对指定 URL 执行带指数退避的下载，并将响应体写入 w。
func (f *RedhatFetcher) doDownloadWithRetry(ctx context.Context, urlStr string, w io.Writer) error {
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}

	maxRetries := f.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	baseDelay := f.BaseDelay
	if baseDelay <= 0 {
		baseDelay = 2 * time.Second
	}

	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			delay := baseDelay * time.Duration(1<<(attempt-1))
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			return fmt.Errorf("redhat download: new request %s: %w", urlStr, err)
		}

		// 支持全局 If-None-Match / If-Modified-Since
		if f.Options.ETag != "" {
			req.Header.Set("If-None-Match", f.Options.ETag)
		}
		if f.Options.LastModified != "" {
			req.Header.Set("If-Modified-Since", f.Options.LastModified)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("redhat download: do request %s (attempt=%d): %w", urlStr, attempt+1, err)
			continue
		}

		if resp.StatusCode == http.StatusNotModified {
			resp.Body.Close()
			return nil
		}

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("redhat download: bad status %s for %s (attempt=%d)", resp.Status, urlStr, attempt+1)
			resp.Body.Close()
			continue
		}

		if _, err := io.Copy(w, resp.Body); err != nil {
			lastErr = fmt.Errorf("redhat download: write body for %s (attempt=%d): %w", urlStr, attempt+1, err)
			resp.Body.Close()
			continue
		}
		resp.Body.Close()

		return nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("redhat download: unknown error after %d attempts", maxRetries+1)
	}
	return lastErr
}

// fetchLatestFileName 从 IndexURL 下载 archive_latest.txt，并解析出最新的 tar.zst 文件名。
func (f *RedhatFetcher) fetchLatestFileName(ctx context.Context) (string, error) {
	indexURL := strings.TrimSpace(f.IndexURL)
	if indexURL == "" {
		indexURL = "https://security.access.redhat.com/data/csaf/v2/vex/archive_latest.txt"
	}

	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, indexURL, nil)
	if err != nil {
		return "", fmt.Errorf("redhat index: new request %s: %w", indexURL, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("redhat index: do request %s: %w", indexURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("redhat index: bad status %s for %s", resp.Status, indexURL)
	}

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 取第一条非空非注释行作为最新文件名，例如：csaf_vex_2026-04-11.tar.zst
		return line, nil
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("redhat index: scan body failed: %w", err)
	}

	return "", fmt.Errorf("redhat index: no valid filename found in %s", indexURL)
}

// DownloadLatest 下载最新的 Red Hat CSAF VEX tar.zst 文件并返回本地路径。
func (f *RedhatFetcher) DownloadLatest(ctx context.Context) (string, error) {
	if f.LocalDir == "" {
		return "", fmt.Errorf("redhat download: LocalDir is empty")
	}

	if err := os.MkdirAll(f.LocalDir, 0o755); err != nil {
		return "", fmt.Errorf("redhat download: mkdir %s: %w", f.LocalDir, err)
	}

	fileName, err := f.fetchLatestFileName(ctx)
	if err != nil {
		return "", err
	}

	baseURL := strings.TrimSpace(f.BaseURL)
	if baseURL == "" {
		baseURL = "https://security.access.redhat.com/data/csaf/v2/vex/"
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}

	urlStr := baseURL + fileName
	localPath := filepath.Join(f.LocalDir, fileName)
	tmpPath := localPath + ".tmp"

	file, err := os.Create(tmpPath)
	if err != nil {
		return "", fmt.Errorf("redhat download: create %s: %w", tmpPath, err)
	}

	if err := f.doDownloadWithRetry(ctx, urlStr, file); err != nil {
		file.Close()
		return "", err
	}
	file.Close()

	if err := os.Rename(tmpPath, localPath); err != nil {
		return "", fmt.Errorf("redhat download: rename %s -> %s: %w", tmpPath, localPath, err)
	}

	// 记录元数据
	if f.MetaStore != nil {
		rec := &vulndb.SourceMetaVersion{
			Source:       common.VulnSourceRedhat,
			FeedName:     fileName,
			LastModified: time.Now().UTC().Format(time.RFC3339),
			Checksum:     "",
		}
		if err := f.MetaStore.UpsertSourceMeta(ctx, rec); err != nil {
			return "", fmt.Errorf("redhat download: upsert meta failed: %w", err)
		}
	}

	return localPath, nil
}

// Fetch 实现 Fetcher 接口：
//  1. 当 SkipDownloads=false 时，先执行 DownloadLatest；
//  2. 然后遍历 LocalDir 下所有 *.tar.zst 文件，以 RawAdvisory 返回本地文件路径。
func (f *RedhatFetcher) Fetch(ctx context.Context) ([]RawAdvisory, error) {
	if !f.Options.SkipDownloads {
		if _, err := f.DownloadLatest(ctx); err != nil {
			return nil, err
		}
	}

	if f.LocalDir == "" {
		return nil, fmt.Errorf("redhat fetch: LocalDir is empty")
	}

	pattern := filepath.Join(f.LocalDir, "*.tar.zst")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("redhat fetch: glob %s: %w", pattern, err)
	}
	if len(paths) == 0 {
		return nil, nil
	}

	var advs []RawAdvisory
	for _, p := range paths {
		advs = append(advs, RawAdvisory{
			Source:  common.VulnSourceRedhat,
			Payload: nil,
			Metadata: map[string]string{
				"file_path": p,
			},
		})
	}

	return advs, nil
}
