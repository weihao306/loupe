package fetcher

import (
	"context"
	"fmt"
	"io"
	"loupe/common"
	"loupe/internal/fetcher/metadata"
	"loupe/internal/vulndb"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// DebianFetcher 负责从 Debian security-tracker 下载 JSON 漏洞数据，并保存到本地 data 目录。
//
// 远端数据源：https://security-tracker.debian.org/tracker/data/json
// 这是一个完整的 JSON 文件（非分片 feed），本实现会：
//   1) 通过带重试的 HTTP GET 下载该 JSON；
//   2) 将其保存到 ./data/debian 目录下，以固定文件名 debian-security-tracker.json；
//   3) 使用 MetaStore 记录/更新该源的元数据（最后修改时间、Checksum 等）。
//
// 上层解析器可以根据 RawAdvisory.Metadata["file_path"] 定位到本地文件进行解析。
//
// 备注：Debian 官方目前未提供类似 NVD .meta 的版本信息，这里仅基于
// MetaStore 中记录的更新时间做一个简单的“成功下载即更新”的策略，后续如有
// ETag / Last-Modified 需求可再扩展。

type DebianFetcher struct {
	// BaseURL 为 Debian security-tracker JSON 数据地址，默认：
	// https://security-tracker.debian.org/tracker/data/json
	BaseURL string

	// Client 为 HTTP 客户端，若为空则使用 http.DefaultClient。
	Client *http.Client

	// MaxRetries 为下载失败时的最大重试次数（不含首次）。<=0 时使用默认值 3。
	MaxRetries int

	// BaseDelay 为重试等待时间基数，实际等待为 BaseDelay * 2^(n-1)。<=0 时使用 2 秒。
	BaseDelay time.Duration

	// LocalDir 为本地存放 Debian 漏洞 JSON 的目录，默认：./data/debian
	LocalDir string

	// MetaStore 用于持久化 Debian 源的元数据信息。
	MetaStore *metadata.MetaStore

	Options Options
}

// NewDebianFetcher 创建一个 DebianFetcher 实例，默认配置指向官方 security-tracker JSON。
func NewDebianFetcher(opts Options, db *vulndb.DB) *DebianFetcher {
	return &DebianFetcher{
		BaseURL:    "https://security-tracker.debian.org/tracker/data/json",
		Client:     http.DefaultClient,
		MaxRetries: 3,
		BaseDelay:  2 * time.Second,
		LocalDir:   "./data/debian",
		MetaStore:  metadata.NewMetaStore(db),
		Options:    opts,
	}
}

// doDownloadWithRetry 对 Debian JSON 地址执行带指数退避的 HTTP GET，并将响应体写入 w。
func (f *DebianFetcher) doDownloadWithRetry(ctx context.Context, urlStr string, w *os.File) error {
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
			return fmt.Errorf("debian download: new request %s: %w", urlStr, err)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("debian download: do request %s (attempt=%d): %w", urlStr, attempt+1, err)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("debian download: bad status %s for %s (attempt=%d)", resp.Status, urlStr, attempt+1)
			resp.Body.Close()
			continue
		}

		// 直接将响应体拷贝到文件，避免一次性读入内存
		if _, err := io.Copy(w, resp.Body); err != nil {
			lastErr = fmt.Errorf("debian download: write body for %s (attempt=%d): %w", urlStr, attempt+1, err)
			resp.Body.Close()
			continue
		}
		resp.Body.Close()

		return nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("debian download: unknown error after %d attempts", maxRetries+1)
	}
	return lastErr
}

// Download 拉取 Debian security-tracker JSON 并保存在本地。
//
// 文件会保存在：LocalDir/debian-security-tracker.json
// 下载完成后会在 MetaStore 中写入一条 SourceMetaVersion 记录，
// 以 Source=VulnSourceDebian、FeedName="debian-security-tracker.json" 标识。
func (f *DebianFetcher) Download(ctx context.Context) (string, error) {
	if f.LocalDir == "" {
		return "", fmt.Errorf("debian download: LocalDir is empty")
	}

	if err := os.MkdirAll(f.LocalDir, 0o755); err != nil {
		return "", fmt.Errorf("debian download: mkdir %s: %w", f.LocalDir, err)
	}

	base := f.BaseURL
	if base == "" {
		base = "https://security-tracker.debian.org/tracker/data/json"
	}

	// 统一使用固定文件名，便于上层解析逻辑查找
	fileName := "debian-security-tracker.json"
	localPath := filepath.Join(f.LocalDir, fileName)
	tmpPath := localPath + ".tmp"

	file, err := os.Create(tmpPath)
	if err != nil {
		return "", fmt.Errorf("debian download: create %s: %w", tmpPath, err)
	}

	if err := f.doDownloadWithRetry(ctx, base, file); err != nil {
		file.Close()
		return "", err
	}
	file.Close()

	if err := os.Rename(tmpPath, localPath); err != nil {
		return "", fmt.Errorf("debian download: rename %s -> %s: %w", tmpPath, localPath, err)
	}

	// 记录元数据：目前仅记录下载时间，Checksum 留空（后续可在解析阶段填充）。
	if f.MetaStore != nil {
		rec := &vulndb.SourceMetaVersion{
			Source:       common.VulnSourceDebian,
			FeedName:     fileName,
			LastModified: time.Now().UTC().Format(time.RFC3339),
			Checksum:     "",
		}
		if err := f.MetaStore.UpsertSourceMeta(ctx, rec); err != nil {
			return "", fmt.Errorf("debian download: upsert meta failed: %w", err)
		}
	}

	return localPath, nil
}

// Fetch 实现 Fetcher 接口，从本地 Debian JSON 文件构造 RawAdvisory。
// 若 Options.SkipDownloads=true，则仅尝试从本地目录读取，不触发网络请求。
func (f *DebianFetcher) Fetch(ctx context.Context) ([]RawAdvisory, error) {
	if !f.Options.SkipDownloads {
		if _, err := f.Download(ctx); err != nil {
			return nil, err
		}
	}

	if f.LocalDir == "" {
		return nil, fmt.Errorf("debian fetch: LocalDir is empty")
	}

	fileName := "debian-security-tracker.json"
	localPath := filepath.Join(f.LocalDir, fileName)

	if _, err := os.Stat(localPath); err != nil {
		if os.IsNotExist(err) {
			// 无数据文件时直接返回空列表，视为“没有 Debian 数据”
			return nil, nil
		}
		return nil, fmt.Errorf("debian fetch: stat %s: %w", localPath, err)
	}

	advs := []RawAdvisory{
		{
			Source:  common.VulnSourceDebian,
			Payload: nil,
			Metadata: map[string]string{
				"file_path": localPath,
			},
		},
	}

	return advs, nil
}
