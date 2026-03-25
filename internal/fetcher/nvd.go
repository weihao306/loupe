package fetcher

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// NVDFetcher 从 NVD 官方 API 拉取原始漏洞数据。
// 参考文档：
//
//	https://nvd.nist.gov/developers/vulnerabilities
//
// 这里只实现一个“按更新时间范围增量拉取”的最小版，
// 并将每个漏洞 JSON 记录封装为 RawAdvisory。
type NVDFetcher struct {
	// BaseURL 为 NVD v2 漏洞 API 基础地址，默认：
	//   https://services.nvd.nist.gov/rest/json/cves/2.0
	BaseURL string

	// APIKey 如果提供，将通过 HTTP Header 传给 NVD，用于提高速率限制。
	APIKey string

	// PageSize 控制单次请求返回记录数，NVD 默认 20, 最大可到 2000。
	// 若为 0，则使用默认 2000。
	PageSize int

	Client *http.Client

	// MaxRetries 抓取失败时的最大重试次数（不含首次尝试）。
	// 为 0 或负数时使用默认值 3。
	MaxRetries int

	// BaseDelay 重试的基础等待时间，实际等待为 BaseDelay * 2^(n-1)。
	// 为 0 时使用默认值 2 秒。
	BaseDelay time.Duration
}

// NewNVDFetcher 创建一个带默认 HTTP Client 的 NVDFetcher。
func NewNVDFetcher() *NVDFetcher {
	return &NVDFetcher{
		Client:     http.DefaultClient,
		PageSize:   2000,
		MaxRetries: 3,
		BaseDelay:  2 * time.Second,
	}
}

// nvdTimeFormat 为 NVD API 要求的时间格式（UTC, ISO8601）。
const nvdTimeFormat = "2006-01-02T15:04:05.000Z"

// nvdResponse 用于解析 NVD v2 API 响应的分页信息。
type nvdResponse struct {
	TotalResults   int `json:"totalResults"`
	ResultsPerPage int `json:"resultsPerPage"`
	StartIndex     int `json:"startIndex"`
}

// buildNVDURL 根据 Options 构造请求 URL。
func (f *NVDFetcher) buildNVDURL(base string, opt Options, startIndex int, pageSize int) (string, error) {
	if base == "" {
		base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}

	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("nvd fetch: parse base url: %w", err)
	}

	q := u.Query()

	// 分页参数
	q.Set("startIndex", fmt.Sprintf("%d", startIndex))
	if pageSize <= 0 {
		pageSize = 2000
	}
	q.Set("resultsPerPage", fmt.Sprintf("%d", pageSize))

	// 增量拉取：仅按 lastModStartDate/lastModEndDate
	// 调用方通常会设置 Since 为上次同步时间。
	if opt.Since != nil {
		// NVD 要求 UTC
		start := opt.Since.UTC()
		q.Set("lastModStartDate", start.Format(nvdTimeFormat))
		// 若调用方未指定结束时间，这里简单设置为 Now；
		// 更精细的控制可以扩展 Options 字段。
		now := time.Now().UTC()
		q.Set("lastModEndDate", now.Format(nvdTimeFormat))
	}

	u.RawQuery = q.Encode()
	return u.String(), nil
}

// doRequestWithRetry 执行带指数退避的 HTTP 请求重试逻辑。
// 仅对网络错误以及 5xx/429 等错误状态码进行重试，
// 并尽量遵守服务器返回的 Retry-After 头。
func (f *NVDFetcher) doRequestWithRetry(ctx context.Context, req *http.Request) (*http.Response, error) {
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
			// 指数退避：BaseDelay * 2^(attempt-1)
			delay := baseDelay * time.Duration(1<<(attempt-1))
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("nvd fetch: do request %s (attempt=%d): %w", req.URL, attempt+1, err)
			continue
		}

		// 对 5xx 与 429 进行重试，其他状态码交由上层处理。
		if resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout ||
			(resp.StatusCode >= 500 && resp.StatusCode <= 599) {

			// 获取 Retry-After 头，若存在则优先按其等待后重试。
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				resp.Body.Close()
				if seconds, parseErr := time.ParseDuration(ra + "s"); parseErr == nil {
					select {
					case <-time.After(seconds):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					continue
				}
			}

			lastErr = fmt.Errorf("nvd fetch: bad status %s for %s (attempt=%d)", resp.Status, req.URL, attempt+1)
			resp.Body.Close()
			continue
		}

		// 对于 2xx / 304 等非重试状态，直接返回给调用方。
		return resp, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("nvd fetch: unknown error after %d attempts", maxRetries+1)
	}
	return nil, lastErr
}

// FetchFromIndex 拉取指定起始位置和页大小的一页数据。
// 由调用方控制翻页逻辑，可在每页处理后立即落库，避免聚合在内存中。
func (f *NVDFetcher) FetchFromIndex(ctx context.Context, opt Options, startIndex int, pageSize int) ([]RawAdvisory, nvdResponse, error) {
	baseURL := f.BaseURL
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}

	urlStr, err := f.buildNVDURL(baseURL, opt, startIndex, pageSize)
	if err != nil {
		return nil, nvdResponse{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, nvdResponse{}, fmt.Errorf("nvd fetch: new request for %s: %w", urlStr, err)
	}

	// API Key（可选）
	if f.APIKey != "" {
		req.Header.Set("apiKey", f.APIKey)
	}

	// HTTP 条件请求头，与 AlpineFetcher 一致使用 Options 中字段
	if opt.ETag != "" {
		req.Header.Set("If-None-Match", opt.ETag)
	}
	if opt.LastModified != "" {
		req.Header.Set("If-Modified-Since", opt.LastModified)
	}

	resp, err := f.doRequestWithRetry(ctx, req)
	if err != nil {
		return nil, nvdResponse{}, err
	}

	var pageInfo nvdResponse
	var advisories []RawAdvisory

	func() {
		defer resp.Body.Close()

		// 304: 数据未变化，直接结束本轮同步
		if resp.StatusCode == http.StatusNotModified {
			return
		}

		if resp.StatusCode != http.StatusOK {
			// NVD 可能返回 4xx/5xx；这里选择直接返回错误，
			// 上层可重试或降级处理。
			err = fmt.Errorf("nvd fetch: unexpected status %s for %s", resp.Status, urlStr)
			return
		}

		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			err = fmt.Errorf("nvd fetch: read body %s: %w", urlStr, readErr)
			return
		}

		// 解析分页信息：totalResults / resultsPerPage / startIndex
		if unmarshalErr := json.Unmarshal(body, &pageInfo); unmarshalErr != nil {
			// 无法解析分页信息时，保守起见只拉这一页。
			pageInfo.ResultsPerPage = pageSize
			pageInfo.StartIndex = startIndex
			pageInfo.TotalResults = startIndex + pageSize
		}

		metadata := map[string]string{
			"start_index": fmt.Sprintf("%d", startIndex),
			"url":         urlStr,
		}
		if etag := resp.Header.Get("ETag"); etag != "" {
			metadata["etag"] = etag
		}
		if lm := resp.Header.Get("Last-Modified"); lm != "" {
			metadata["last_modified"] = lm
		}

		// 保持与原实现兼容：一页一个 RawAdvisory，Payload 为整页 JSON
		if resp.StatusCode == http.StatusOK {
			adv := RawAdvisory{
				Source:   SourceNVD,
				Payload:  body,
				Metadata: metadata,
			}
			advisories = append(advisories, adv)
		}
	}()

	if err != nil {
		return nil, nvdResponse{}, err
	}

	return advisories, pageInfo, nil
}

// Fetch 从 NVD API 拉取一批原始漏洞公告，支持自动翻页，
// 直到当前时间窗口内的数据全部读取完毕。
//
// 保留该方法以兼容旧调用方，内部基于 FetchFromIndex 实现。
func (f *NVDFetcher) Fetch(ctx context.Context, opt Options) ([]RawAdvisory, error) {
	var result []RawAdvisory

	startIndex := opt.StartIndex
	pageSize := opt.PageSize
	if pageSize <= 0 {
		pageSize = f.PageSize
	}
	if pageSize <= 0 {
		pageSize = 2000
	}

	for {
		pageAdvs, pageInfo, err := f.FetchFromIndex(ctx, opt, startIndex, pageSize)
		if err != nil {
			return nil, err
		}
		if len(pageAdvs) == 0 {
			break
		}
		result = append(result, pageAdvs...)

		// 基于 NVD 返回的分页参数计算是否还有下一页
		// 当 startIndex + resultsPerPage >= totalResults 时说明已是最后一页。
		if pageInfo.ResultsPerPage <= 0 {
			// 兜底：如果接口没给出有效的 resultsPerPage，则按当前配置翻下一页。
			pageInfo.ResultsPerPage = pageSize
		}

		nextIndex := pageInfo.StartIndex + pageInfo.ResultsPerPage
		if nextIndex >= pageInfo.TotalResults {
			break
		}

		startIndex = nextIndex
	}

	if len(result) == 0 {
		return nil, nil
	}
	return result, nil
}
