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
	"strings"
	"time"
)

// UbuntuFetcher 负责从 Canonical OVAL 源下载 Ubuntu OVAL XML（bz2 压缩包）到本地目录。
//
// 典型链接形式：
//   https://security-metadata.canonical.com/oval/com.ubuntu.bionic.pkg.oval.xml.bz2
// 其中 "bionic" 为发行版代号，需要根据配置进行替换。
//
// 工作流：
//   1) Download: 根据 Releases 列表拼出 URL，下载 .xml.bz2 到 LocalDir；
//   2) Fetch: 在必要时触发 Download，然后将本地文件路径作为 RawAdvisory 返回。
//      实际 XML 解析由上层解析器负责。

type UbuntuFetcher struct {
	// BaseURL 为 Canonical Ubuntu OVAL 基础地址，末尾必须带斜杠。
	// 默认为：https://security-metadata.canonical.com/oval/
	BaseURL string

	// Releases 为需要拉取的 Ubuntu 发行版代号列表，例如：
	//   []string{"bionic", "focal", "jammy"}
	// 若为空，默认使用 defaultUbuntuReleases。
	Releases []string

	// LocalDir 为本地存放 OVAL 压缩文件的目录，默认：./data/ubuntu
	LocalDir string

	// Client 为 HTTP 客户端，若为空则使用 http.DefaultClient。
	Client *http.Client

	// MaxRetries 为下载失败时的最大重试次数（不含首次）。<=0 时使用默认值 3。
	MaxRetries int

	// BaseDelay 为重试等待时间基数，实际等待为 BaseDelay * 2^(n-1)。<=0 时使用 2 秒。
	BaseDelay time.Duration

	// MetaStore 用于持久化每个 release 对应的元数据（last-modified 等），便于后续增量。
	MetaStore *metadata.MetaStore

	Options Options
}

// 默认 Ubuntu 发行版列表，基于 common.UbuntuReleaseMap 的 key 自动构建，
// 保证与全局发行版映射保持一致。
var defaultUbuntuReleases = func() []string {
	releases := make([]string, 0, len(common.UbuntuReleaseMap))
	for codename := range common.UbuntuReleaseMap {
		releases = append(releases, codename)
	}
	return releases
}()

// NewUbuntuFetcher 创建一个 UbuntuFetcher，使用 Canonical 官方 OVAL 源并写入 ./data/ubuntu。
func NewUbuntuFetcher(opts Options, db *vulndb.DB) *UbuntuFetcher {
	return &UbuntuFetcher{
		BaseURL:    "https://security-metadata.canonical.com/oval/",
		Releases:   nil,
		LocalDir:   "./data/ubuntu",
		Client:     http.DefaultClient,
		MaxRetries: 3,
		BaseDelay:  2 * time.Second,
		MetaStore:  metadata.NewMetaStore(db),
		Options:    opts,
	}
}

// ubuntuFileName 根据 release 生成远端文件名。
// 例如：bionic => com.ubuntu.bionic.pkg.oval.xml.bz2
func ubuntuFileName(release string) string {
	return fmt.Sprintf("com.ubuntu.%s.pkg.oval.xml.bz2", release)
}

// doDownloadWithRetry 对指定 URL 执行带指数退避的下载，并将响应体写入 w。
func (f *UbuntuFetcher) doDownloadWithRetry(ctx context.Context, urlStr string, w *os.File) error {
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
			return fmt.Errorf("ubuntu download: new request %s: %w", urlStr, err)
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
			lastErr = fmt.Errorf("ubuntu download: do request %s (attempt=%d): %w", urlStr, attempt+1, err)
			continue
		}

		if resp.StatusCode == http.StatusNotModified {
			resp.Body.Close()
			return nil
		}

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("ubuntu download: bad status %s for %s (attempt=%d)", resp.Status, urlStr, attempt+1)
			resp.Body.Close()
			continue
		}

		if _, err := io.Copy(w, resp.Body); err != nil {
			lastErr = fmt.Errorf("ubuntu download: write body for %s (attempt=%d): %w", urlStr, attempt+1, err)
			resp.Body.Close()
			continue
		}
		resp.Body.Close()

		return nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("ubuntu download: unknown error after %d attempts", maxRetries+1)
	}
	return lastErr
}

// Download 拉取所有配置的 Ubuntu 发行版 OVAL XML（bz2）到本地目录，并返回已下载文件路径列表。
//
// 下载完成后，会针对每个 release 在 MetaStore 中写入一条 SourceMetaVersion 记录，
// 以 Source=VulnSourceUbuntu、FeedName=com.ubuntu.<release>.pkg.oval.xml.bz2 标识，
// LastModified 采用当前时间，Checksum 暂留空（后续可在解析阶段填充）。
func (f *UbuntuFetcher) Download(ctx context.Context) ([]string, error) {
	if f.LocalDir == "" {
		return nil, fmt.Errorf("ubuntu download: LocalDir is empty")
	}

	if err := os.MkdirAll(f.LocalDir, 0o755); err != nil {
		return nil, fmt.Errorf("ubuntu download: mkdir %s: %w", f.LocalDir, err)
	}

	baseURL := f.BaseURL
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://security-metadata.canonical.com/oval/"
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}

	releases := f.Releases
	if len(releases) == 0 {
		releases = defaultUbuntuReleases
	}

	var paths []string

	for _, rel := range releases {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		rel = strings.TrimSpace(rel)
		if rel == "" {
			continue
		}

		fileName := ubuntuFileName(rel)
		urlStr := baseURL + fileName
		localPath := filepath.Join(f.LocalDir, fileName)
		tmpPath := localPath + ".tmp"

		file, err := os.Create(tmpPath)
		if err != nil {
			return nil, fmt.Errorf("ubuntu download: create %s: %w", tmpPath, err)
		}

		if err := f.doDownloadWithRetry(ctx, urlStr, file); err != nil {
			file.Close()
			return nil, err
		}
		file.Close()

		if err := os.Rename(tmpPath, localPath); err != nil {
			return nil, fmt.Errorf("ubuntu download: rename %s -> %s: %w", tmpPath, localPath, err)
		}

		// 写入/更新元数据记录
		if f.MetaStore != nil {
			rec := &vulndb.SourceMetaVersion{
				Source:       common.VulnSourceUbuntu,
				FeedName:     fileName,
				LastModified: time.Now().UTC().Format(time.RFC3339),
				Checksum:     "",
			}
			if err := f.MetaStore.UpsertSourceMeta(ctx, rec); err != nil {
				return nil, fmt.Errorf("ubuntu download: upsert meta failed for %s: %w", fileName, err)
			}
		}

		paths = append(paths, localPath)
	}

	return paths, nil
}

// Fetch 实现 Fetcher 接口：
//  1. 当 SkipDownloads=false 时，先执行 Download；
//  2. 然后遍历 LocalDir 下所有 com.ubuntu.*.pkg.oval.xml.bz2 文件，
//     以 RawAdvisory 的形式返回本地文件路径。
func (f *UbuntuFetcher) Fetch(ctx context.Context) ([]RawAdvisory, error) {
	if !f.Options.SkipDownloads {
		if _, err := f.Download(ctx); err != nil {
			return nil, err
		}
	}

	if f.LocalDir == "" {
		return nil, fmt.Errorf("ubuntu fetch: LocalDir is empty")
	}

	pattern := filepath.Join(f.LocalDir, "com.ubuntu.*.pkg.oval.xml.bz2")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("ubuntu fetch: glob %s: %w", pattern, err)
	}
	if len(paths) == 0 {
		return nil, nil
	}

	var advs []RawAdvisory
	for _, p := range paths {
		advs = append(advs, RawAdvisory{
			Source:  common.VulnSourceUbuntu,
			Payload: nil,
			Metadata: map[string]string{
				"file_path": p,
			},
		})
	}

	return advs, nil
}
