package fetcher

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"loupe/common"
	"loupe/internal/fetcher/metadata"
	"loupe/internal/logger"
	"loupe/internal/vulndb"
)

// RedhatFetcher 负责通过 Red Hat Security Data API 按“发行版本”拉取安全数据，并将
// 原始 JSON 文件下载到本地，再通过 RawAdvisory 向上层暴露本地文件路径，供解析器使用。
//
// 设计目标：
//   - Fetcher 只负责“拉取 & 本地存储 & 元数据记录”；
//   - 实际 JSON 结构解析交给 parser 层（RedhatParser）；
//   - 支持按产品发行版本（如 RHEL7/8/9）分别下载，减少不必要数据量；
//   - 仍然通过 MetaStore 记录每个发行版 feed 的拉取时间等信息。
//
// Red Hat Security Data API 相关文档：
//   https://access.redhat.com/documentation/en-us/red_hat_security_data_api
//   https://www.redhat.com/en/blog/gathering-security-data-using-red-hat-security-data-api

type RedhatFetcher struct {
	// BaseURL 为 Security Data API 的基础 URL，末尾必须带斜杠。
	// 例如：https://access.redhat.com/hydra/rest/securitydata/
	BaseURL string

	// Products 表示要拉取的 Red Hat 产品/发行版本列表，例如：
	//   ["rhel-7", "rhel-8", "rhel-9"]
	// 实际会映射到 API 的查询参数中。
	Products []string

	// SinceYear 表示仅拉取该年份及之后的 CVE（含边界），用于控制数据量，例如：2014。
	// 约定：SinceYear <= 0 表示“全量模式”，不对年份做过滤，文件命名也不带 since 前缀。
	SinceYear int

	// LocalDir 为本地存放 Red Hat Security Data 文件的目录，默认：./data/redhat
	LocalDir string

	// Client 为 HTTP 客户端，若为空则使用 http.DefaultClient。
	Client *http.Client

	// MaxRetries 为下载失败时的最大重试次数（不含首次）。<=0 时使用默认值 3。
	MaxRetries int

	// BaseDelay 为重试等待时间基数，实际等待为 BaseDelay * 2^(n-1)。<=0 时使用 2 秒。
	BaseDelay time.Duration

	// MetaStore 用于持久化每个发行版 feed 的元数据（文件名、下载时间等）。
	MetaStore *metadata.MetaStore

	Options Options
}

// NewRedhatFetcher 创建一个 RedhatFetcher，使用 Red Hat Security Data API 并写入 ./data/redhat。
// 默认是“全量模式”：SinceYear = 0，不对年份做截断，文件命名也不带 since 前缀。
func NewRedhatFetcher(opts Options, db *vulndb.DB) *RedhatFetcher {
	return &RedhatFetcher{
		BaseURL:    "https://access.redhat.com/hydra/rest/securitydata/",
		Products:   []string{"rhel-6", "rhel-7", "rhel-8", "rhel-9", "rhel-10"},
		SinceYear:  0, // 全量模式，不按年份过滤
		LocalDir:   "./data/redhat",
		Client:     http.DefaultClient,
		MaxRetries: 3,
		BaseDelay:  2 * time.Second,
		MetaStore:  metadata.NewMetaStore(db),
		Options:    opts,
	}
}

// doDownloadWithRetry 对指定 URL 执行带指数退避的下载，并将响应体写入本地文件。
func (f *RedhatFetcher) doDownloadWithRetry(ctx context.Context, urlStr, localPath string) error {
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

	// 先创建临时文件，写完后再 rename，避免半写文件。
	tmpPath := localPath + ".tmp"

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

		file, err := os.Create(tmpPath)
		if err != nil {
			return fmt.Errorf("redhat download: create %s: %w", tmpPath, err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			file.Close()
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
			file.Close()
			lastErr = fmt.Errorf("redhat download: do request %s (attempt=%d): %w", urlStr, attempt+1, err)
			continue
		}

		if resp.StatusCode == http.StatusNotModified {
			resp.Body.Close()
			file.Close()
			// 不更新文件内容，但认为成功（本地已有最新版本）。
			return nil
		}

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("redhat download: bad status %s for %s (attempt=%d)", resp.Status, urlStr, attempt+1)
			resp.Body.Close()
			file.Close()
			continue
		}

		if _, err := io.Copy(file, resp.Body); err != nil {
			lastErr = fmt.Errorf("redhat download: write body for %s (attempt=%d): %w", urlStr, attempt+1, err)
			resp.Body.Close()
			file.Close()
			continue
		}
		resp.Body.Close()
		file.Close()

		if err := os.Rename(tmpPath, localPath); err != nil {
			lastErr = fmt.Errorf("redhat download: rename %s -> %s: %w", tmpPath, localPath, err)
			continue
		}

		return nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("redhat download: unknown error after %d attempts", maxRetries+1)
	}
	return lastErr
}

// buildAPIURLForProduct 构造指定产品与年份范围的 Security Data API URL。
// 这里采用按 CVE JSON 列表的方式：
//
//	/cve.json?product=rhel-8&after=2014-01-01
//
// 实际参数可以根据需要调整，例如增加 before/is_affected 等过滤条件。
func (f *RedhatFetcher) buildAPIURLForProduct(product string) string {
	baseURL := strings.TrimSpace(f.BaseURL)
	if baseURL == "" {
		baseURL = "https://access.redhat.com/hydra/rest/securitydata/"
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}

	year := f.SinceYear
	if year > 0 {
		// 按年模式：只拉取该年份及之后的数据
		after := fmt.Sprintf("%04d-01-01", year)
		return fmt.Sprintf("%scve.json?product=%s&after=%s", baseURL, product, after)
	}

	// 全量模式：不加 after 参数，由 API 返回全部历史数据
	return fmt.Sprintf("%scve.json?product=%s", baseURL, product)
}

// downloadForProduct 使用 Security Data API 为单个产品下载 CVE JSON，并返回本地文件路径。
func (f *RedhatFetcher) downloadForProduct(ctx context.Context, product string) (string, error) {
	if f.LocalDir == "" {
		return "", fmt.Errorf("redhat download: LocalDir is empty")
	}

	if err := os.MkdirAll(f.LocalDir, 0o755); err != nil {
		return "", fmt.Errorf("redhat download: mkdir %s: %w", f.LocalDir, err)
	}

	urlStr := f.buildAPIURLForProduct(product)

	// 以 product + SinceYear 命名本地文件：
	//   - SinceYear > 0: redhat-<product>-since-<year>-cve.json
	//   - SinceYear <= 0: redhat-<product>-cve.json（全量模式）
	year := f.SinceYear
	var fileName string
	if year > 0 {
		fileName = fmt.Sprintf("redhat-%s-since-%d-cve.json", product, year)
	} else {
		fileName = fmt.Sprintf("redhat-%s-cve.json", product)
	}
	localPath := filepath.Join(f.LocalDir, fileName)

	fmt.Printf("[Redhat] start download Security Data API: product=%s, url=%s\n", product, urlStr)
	logger.Info("[Redhat] start download Security Data API for product=%s, url=%s", product, urlStr)

	if err := f.doDownloadWithRetry(ctx, urlStr, localPath); err != nil {
		return "", err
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

	fmt.Printf("[Redhat] finished download Security Data API: product=%s, saved=%s\n", product, localPath)
	logger.Info("[Redhat] finished download Security Data API for product=%s, saved=%s", product, localPath)

	return localPath, nil
}

// Fetch 实现 Fetcher 接口：
//  1. 当 SkipDownloads=false 时，依次对配置的 Products 调用 Security Data API 下载 JSON；
//  2. 然后遍历 LocalDir 下符合命名模式的 JSON 文件，以 RawAdvisory 返回本地文件路径，
//     实际解析由 RedhatParser 负责。
func (f *RedhatFetcher) Fetch(ctx context.Context) ([]RawAdvisory, error) {
	if !f.Options.SkipDownloads {
		if len(f.Products) == 0 {
			// 默认至少拉取一个通用产品，避免配置为空导致无任何数据。
			f.Products = []string{"rhel-8"}
		}

		for _, product := range f.Products {
			product = strings.TrimSpace(product)
			if product == "" {
				continue
			}

			if _, err := f.downloadForProduct(ctx, product); err != nil {
				return nil, err
			}
		}
	}

	if f.LocalDir == "" {
		return nil, fmt.Errorf("redhat fetch: LocalDir is empty")
	}

	year := f.SinceYear

	var patterns []string
	if year <= 0 {
		// 全量模式：使用不带 since 的文件
		patterns = append(patterns, filepath.Join(f.LocalDir, "redhat-*-cve.json"))
	} else {
		// 按年份模式：仅使用带 since-year 的文件
		patterns = append(patterns, filepath.Join(f.LocalDir, fmt.Sprintf("redhat-*-since-%d-cve.json", year)))
	}

	var paths []string
	for _, pattern := range patterns {
		ps, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("redhat fetch: glob %s: %w", pattern, err)
		}
		paths = append(paths, ps...)
	}

	if len(paths) == 0 {
		return nil, nil
	}

	var advs []RawAdvisory
	for _, p := range paths {
		meta := map[string]string{
			"file_path": p,
		}
		if year > 0 {
			meta["since_year"] = strconv.Itoa(year)
		}

		advs = append(advs, RawAdvisory{
			Source:   common.VulnSourceRedhat,
			Payload:  nil,
			Metadata: meta,
		})
	}

	return advs, nil
}
