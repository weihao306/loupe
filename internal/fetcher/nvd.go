package fetcher

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// NVDFetcher 负责通过 NVD JSON 2.0 Feeds（.json.gz）下载并本地解析 CVE 数据。
//
// 工作流：
//   1) DownloadFeeds: 根据给定的 feed 名称列表，从网络下载 .json.gz 到 LocalFeedDir；
//      - 如未传入 names，则默认从 2002 年到当前年份的 year feeds 全量下载，
//        即 nvdcve-2.0-2002.json.gz ... nvdcve-2.0-<current>.json.gz。
//      - 下载前会先请求对应的 .meta 文件，并根据 lastModifiedDate 判断是否需要重新下载。
//        对于 lastModifiedDate 与本地版本表一致的 feed，将跳过下载，以减少网络和解析压力。
//   2) Fetch / FetchFromIndex: 直接从 LocalFeedDir 中读取 *.json.gz，解压并作为 RawAdvisory 返回；
//   3) 上层 NVDParser 使用 ParsePage 解析 RawAdvisory.Payload（完整 JSON），无需关心来源。
//
// 元数据版本表在 internal/vulndb 中维护：
//   - 表名：nvd_meta_versions
//   - 用于记录每个 feed（例如 nvdcve-2.0-2024.json.gz）的 lastModifiedDate / sha256 等信息。
//   - DownloadFeeds 会调用 MetaStore 接口读取和更新这些元信息。

// NVDMetaVersion 存储在数据库中的单条 NVD feed 元信息记录（由 vulndb 模块定义）。
// 这里定义一个精简接口，用于解耦 fetcher 与具体 DB 实现。
type NVDMetaRecord struct {
	FeedName         string
	LastModifiedDate string
	SHA256           string
}

// NVDMetaStore 抽象出 NVD feed 元信息在数据库中的读写接口。
// 由 internal/vulndb 实现，并在构造 NVDFetcher 时注入。

type NVDMetaStore interface {
	GetNVDMeta(ctx context.Context, feedName string) (*NVDMetaRecord, error)
	UpsertNVDMeta(ctx context.Context, meta *NVDMetaRecord) error
}

type NVDFetcher struct {
	// JSON 2.0 Feeds（压缩包）下载基础地址，默认：https://nvd.nist.gov/feeds/json/cve/2.0
	FeedBaseURL string

	// HTTP 客户端，用于下载 .json.gz。若为空则使用 http.DefaultClient。
	Client *http.Client

	// MaxRetries 为下载失败时的最大重试次数（不含首次）。<=0 时使用默认值 3。
	MaxRetries int

	// BaseDelay 为重试的基础等待时间，实际等待为 BaseDelay * 2^(n-1)。<=0 时使用 2 秒。
	BaseDelay time.Duration

	// LocalFeedDir 为本地存放 NVD JSON 2.0 feed 压缩包（*.json.gz）的目录。
	// 目录结构示例：
	//   LocalFeedDir/
	//     nvdcve-2.0-2002.json.gz
	//     nvdcve-2.0-2003.json.gz
	//     ...
	//     nvdcve-2.0-2024.json.gz
	//     nvdcve-2.0-2025.json.gz
	//     nvdcve-2.0-modified.json.gz
	LocalFeedDir string

	// MetaStore 用于持久化 NVD feed 的 .meta 信息，以便下次运行时做增量判断。
	MetaStore NVDMetaStore
}

// NewNVDFetcher 创建一个 NVDFetcher 实例，默认使用 NVD JSON 2.0 Feeds 模式。
func NewNVDFetcher() *NVDFetcher {
	return &NVDFetcher{
		Client:      http.DefaultClient,
		FeedBaseURL: "https://nvd.nist.gov/feeds/json/cve/2.0",
		MaxRetries:  3,
		BaseDelay:   2 * time.Second,
		// 默认将本地 feed 目录设置为 ./data/nvd/cve，调用方也可以根据需要覆盖。
		LocalFeedDir: "./data/nvd/cve",
	}
}

type nvdResponse struct {
	TotalResults   int `json:"totalResults"`
	ResultsPerPage int `json:"resultsPerPage"`
	StartIndex     int `json:"startIndex"`
}

// doDownloadWithRetry 对单个 URL 执行带指数退避的 HTTP GET，并将响应体写入 w。
func (f *NVDFetcher) doDownloadWithRetry(ctx context.Context, urlStr string, w io.Writer) error {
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
			return fmt.Errorf("nvd download: new request %s: %w", urlStr, err)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("nvd download: do request %s (attempt=%d): %w", urlStr, attempt+1, err)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("nvd download: bad status %s for %s (attempt=%d)", resp.Status, urlStr, attempt+1)
			resp.Body.Close()
			continue
		}

		_, err = io.Copy(w, resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("nvd download: write body for %s (attempt=%d): %w", urlStr, attempt+1, err)
			continue
		}
		return nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("nvd download: unknown error after %d attempts", maxRetries+1)
	}
	return lastErr
}

// nvdMetaInfo 表示从 .meta 明文文件解析出的信息。
type nvdMetaInfo struct {
	LastModifiedDate string
	Size             int64
	ZipSize          int64
	GZSize           int64
	SHA256           string
}

// parseMetaContent 从 nvdcve-2.0-*.meta 内容中解析关键信息。
func parseMetaContent(r io.Reader) (*nvdMetaInfo, error) {
	scanner := bufio.NewScanner(r)
	meta := &nvdMetaInfo{}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		switch key {
		case "lastModifiedDate":
			meta.LastModifiedDate = value
		case "size":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil {
				meta.Size = v
			}
		case "zipSize":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil {
				meta.ZipSize = v
			}
		case "gzSize":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil {
				meta.GZSize = v
			}
		case "sha256":
			meta.SHA256 = value
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("nvd meta: scan meta file failed: %w", err)
	}

	if meta.LastModifiedDate == "" {
		return nil, fmt.Errorf("nvd meta: missing lastModifiedDate")
	}

	return meta, nil
}

// fetchMetaInfo 从远端获取某个 feed 对应的 .meta 文件并解析。
func (f *NVDFetcher) fetchMetaInfo(ctx context.Context, feedName string) (*nvdMetaInfo, error) {
	base := f.FeedBaseURL
	if base == "" {
		base = "https://nvd.nist.gov/feeds/json/cve/2.0"
	}
	base = strings.TrimRight(base, "/")

	// feedName 例如 nvdcve-2.0-2026.json.gz，对应的 meta 是去掉 .gz 后改为 .meta
	trimmed := strings.TrimSuffix(feedName, ".gz")
	metaName := strings.TrimSuffix(trimmed, ".json") + ".meta"
	urlStr := base + "/" + metaName

	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, fmt.Errorf("nvd meta: new request %s: %w", urlStr, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nvd meta: request %s failed: %w", urlStr, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nvd meta: bad status %s for %s", resp.Status, urlStr)
	}

	meta, err := parseMetaContent(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("nvd meta: parse %s failed: %w", urlStr, err)
	}
	return meta, nil
}

// defaultFeedNames 根据当前年份生成从 2002 年开始的 year feeds 名称列表。
// 例如：2002..2026 => nvdcve-2.0-2002.json.gz ... nvdcve-2.0-2026.json.gz。
func defaultFeedNames() []string {
	currentYear := time.Now().Year()
	startYear := 2002
	if currentYear < startYear {
		currentYear = startYear
	}

	var names []string
	for year := startYear; year <= currentYear; year++ {
		name := "nvdcve-2.0-" + strconv.Itoa(year) + ".json.gz"
		names = append(names, name)
	}
	return names
}

// DownloadFeeds 从 NVD 官方 JSON 2.0 Feeds 下载指定的压缩包到 LocalFeedDir。
//
// 如果 names 为空或全是空字符串，则自动使用默认 year feeds：
//
//	从 2002 年开始到当前年份（根据当前系统时间计算）。
//
// 对每个 feed，会先下载并解析对应的 .meta 文件，与本地 MetaStore 中记录的版本做比较：
//   - 若 lastModifiedDate 相同，则跳过该 feed 的 .json.gz 下载；
//   - 若不同或本地无记录，则下载 .json.gz，并在成功后更新 MetaStore 中该 feed 的记录。
func (f *NVDFetcher) DownloadFeeds(ctx context.Context, names []string) error {
	if f.LocalFeedDir == "" {
		return fmt.Errorf("nvd download: LocalFeedDir is empty")
	}

	if err := os.MkdirAll(f.LocalFeedDir, 0o755); err != nil {
		return fmt.Errorf("nvd download: mkdir %s: %w", f.LocalFeedDir, err)
	}

	// 过滤掉空字符串
	filtered := make([]string, 0, len(names))
	for _, n := range names {
		if strings.TrimSpace(n) != "" {
			filtered = append(filtered, strings.TrimSpace(n))
		}
	}
	if len(filtered) == 0 {
		filtered = defaultFeedNames()
	}

	base := f.FeedBaseURL
	if base == "" {
		base = "https://nvd.nist.gov/feeds/json/cve/2.0"
	}
	base = strings.TrimRight(base, "/")

	for _, name := range filtered {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// 1) 获取远端 .meta，并与本地版本比较
		var remoteMeta *nvdMetaInfo
		var err error
		if f.MetaStore != nil {
			remoteMeta, err = f.fetchMetaInfo(ctx, name)
			if err != nil {
				return err
			}

			localMeta, err := f.MetaStore.GetNVDMeta(ctx, name)
			if err != nil {
				return fmt.Errorf("nvd download: get local meta for %s failed: %w", name, err)
			}
			// 仅当本地已有 meta 且对应的 .json.gz 文件也存在时，才根据 lastModifiedDate 跳过下载。
			// 这样可以避免：文件曾经损坏或被手动删除，但 meta 记录仍为最新，导致永远 skip 的情况。
			if localMeta != nil && localMeta.LastModifiedDate == remoteMeta.LastModifiedDate {
				localPath := filepath.Join(f.LocalFeedDir, name)
				if _, statErr := os.Stat(localPath); statErr == nil {
					// 文件存在且元数据一致，安全跳过下载
					fmt.Printf("[NVD] skip feed %s (lastModifiedDate unchanged: %s)\n", name, remoteMeta.LastModifiedDate)
					continue
				}
				// 文件不存在或无法访问时，视为需要重新下载，避免坏文件/缺失文件被永远跳过。
				fmt.Printf("[NVD] force re-download feed %s because local file is missing or inaccessible (lastModifiedDate=%s)\n", name, remoteMeta.LastModifiedDate)
			}
		}

		urlStr := base + "/" + name
		localPath := filepath.Join(f.LocalFeedDir, name)

		tmpPath := localPath + ".tmp"
		file, err := os.Create(tmpPath)
		if err != nil {
			return fmt.Errorf("nvd download: create %s: %w", tmpPath, err)
		}

		if err := f.doDownloadWithRetry(ctx, urlStr, file); err != nil {
			file.Close()
			return err
		}
		file.Close()

		if err := os.Rename(tmpPath, localPath); err != nil {
			return fmt.Errorf("nvd download: rename %s -> %s: %w", tmpPath, localPath, err)
		}

		// 2) 更新本地 MetaStore 记录
		if f.MetaStore != nil && remoteMeta != nil {
			rec := &NVDMetaRecord{
				FeedName:         name,
				LastModifiedDate: remoteMeta.LastModifiedDate,
				SHA256:           remoteMeta.SHA256,
			}
			if err := f.MetaStore.UpsertNVDMeta(ctx, rec); err != nil {
				return fmt.Errorf("nvd download: upsert meta for %s failed: %w", name, err)
			}
		}
	}

	return nil
}

// fetchFromLocalFeeds 从 LocalFeedDir 目录中读取所有 NVD JSON 2.0 feed
// 压缩包（*.json.gz），按文件名匹配并依次解压加载为 RawAdvisory。
func (f *NVDFetcher) fetchFromLocalFeeds(ctx context.Context) ([]RawAdvisory, error) {
	if f.LocalFeedDir == "" {
		return nil, fmt.Errorf("nvd local feed: LocalFeedDir is empty")
	}

	pattern := filepath.Join(f.LocalFeedDir, "nvdcve-2.0-*.json.gz")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("nvd local feed: glob %s: %w", pattern, err)
	}
	if len(paths) == 0 {
		return nil, nil
	}

	var advisories []RawAdvisory

	for _, p := range paths {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		file, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("nvd local feed: open %s: %w", p, err)
		}

		gzr, err := gzip.NewReader(file)
		if err != nil {
			file.Close()
			return nil, fmt.Errorf("nvd local feed: new gzip reader %s: %w", p, err)
		}

		data, err := io.ReadAll(gzr)
		gzr.Close()
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("nvd local feed: read %s: %w", p, err)
		}

		// 简单校验 JSON 结构是否为对象，防止文件损坏
		var tmp map[string]interface{}
		if err := json.Unmarshal(data, &tmp); err != nil {
			return nil, fmt.Errorf("nvd local feed: invalid json in %s: %w", p, err)
		}

		advisories = append(advisories, RawAdvisory{
			Source:  SourceNVD,
			Payload: data,
			Metadata: map[string]string{
				"file_path": p,
			},
		})
	}

	return advisories, nil
}

// Fetch 保留旧接口签名，但不再从远程 API 分页抓取，而是：
//  1. 先根据本地 MetaStore / .meta 信息自动增量下载 feeds（DownloadFeeds）
//  2. 再从本地 feeds 目录读取并返回 RawAdvisory 列表。
func (f *NVDFetcher) Fetch(ctx context.Context, opts Options) ([]RawAdvisory, error) {
	// 先拉取/更新所有 feeds，names 为空时会自动使用默认 year feeds。

	if !opts.SkipDownloads {
		if err := f.DownloadFeeds(ctx, nil); err != nil {
			return nil, err
		}
	}

	advs, err := f.fetchFromLocalFeeds(ctx)
	if err != nil {
		return nil, err
	}
	if len(advs) == 0 {
		return nil, nil
	}
	return advs, nil
}
