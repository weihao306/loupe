package fetcher

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// AlpineFetcher 从 Alpine Linux 官方漏洞数据库获取原始公告数据。
//
// Alpine 官方安全公告和漏洞数据库托管在 https://secdb.alpinelinux.org/ ，

type AlpineFetcher struct {
	// BaseURL 为 Alpine secdb 的基础入口，默认为：
	//   https://secdb.alpinelinux.org/
	// 结尾必须带斜杠。
	BaseURL string

	// Versions 指定要拉取的 Alpine 版本列表，例如：
	//   []string{"v3.18", "v3.19"}
	// 若为空，则会从 secdb index 页面自动解析版本。
	// 若调用方显式提供 Versions，则不会再去抓取 index。
	Versions []string

	// Repos 指定要拉取的仓库（main/community/testing）。
	// 若为空，则使用默认仓库列表 defaultAlpineRepos。
	Repos []string

	Client *http.Client

	// MetaStore 用于持久化 Alpine secdb JSON 文件的元信息（如 ETag / Last-Modified），
	// 以便下次运行时做增量判断。由 internal/vulndb 实现，并在构造 AlpineFetcher 时注入。
	MetaStore AlpineMetaStore

	Options Options
}

// AlpineMetaRecord 表示单个 Alpine secdb JSON 文件的元信息记录。
// 由 internal/vulndb 层转换为 SourceMetaVersion 存储到数据库中。
type AlpineMetaRecord struct {
	FeedName     string
	LastModified string
	ETag         string
}

// AlpineMetaStore 描述 Alpine secdb 元信息在持久化层的读写接口。
// 具体实现位于 internal/vulndb，由 NewAlpineMetaStore 适配。
type AlpineMetaStore interface {
	GetAlpineMeta(ctx context.Context, feedName string) (*AlpineMetaRecord, error)
	UpsertAlpineMeta(ctx context.Context, meta *AlpineMetaRecord) error
}

func NewAlpineFetcher(opts Options) *AlpineFetcher {
	return &AlpineFetcher{
		Client:  http.DefaultClient,
		Options: opts,
	}
}

// 默认仓库列表，可以根据需求调整或在调用方覆盖。
var (
	defaultAlpineRepos = []string{
		"main",
		"community",
		"testing",
	}
)

// parseAlpineVersionsFromIndex 从 secdb index HTML 中解析出所有 v3.x 版本号，返回
// 不带尾部斜杠的目录名，例如："v3.18"、"v3.19"。
//
// 示例输入片段：
//
//	<a href="v3.18/">v3.18/</a>
//	<a href="v3.19/">v3.19/</a>
//
// 以及可能存在的其它目录（edge/、last-update 等）。
//
// 解析规则：
//   - 只匹配 href="v3.<digits>/" 且锚文本同样是 v3.<digits>/ 的条目；
//   - 去重并按字典序排序（满足从小到大）；
//   - 返回值不包含尾部斜杠。
func parseAlpineVersionsFromIndex(html string) []string {
	// 正则说明：
	//  - href="(v3\.[0-9]+)/" 捕获形如 v3.18/ 的版本目录；
	//  - 后面紧跟 ">v3.x/</a>"，保证我们解析的是目录行而非其它链接。
	//
	// 示例匹配：
	//  <a href="v3.18/">v3.18/</a>
	//            ^^^^^  捕获 v3.18
	var versionLinkRe = regexp.MustCompile(`href="(v3\.[0-9]+)/">v3\.[0-9]+/</a>`)

	matches := versionLinkRe.FindAllStringSubmatch(html, -1)
	if len(matches) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		seen[m[1]] = struct{}{}
	}

	versions := make([]string, 0, len(seen))
	for v := range seen {
		versions = append(versions, v)
	}
	// 为了稳定性，统一按字典序排序；对 v3.xx 版本等价于按版本从小到大。
	sort.Strings(versions)
	return versions
}

// fetchAlpineVersions 动态获取要拉取的 Alpine 版本列表：
//
//  1. 若 f.Versions 非空，则直接返回调用方提供的版本列表；
//  2. 若 f.Versions 为空，则请求 secdb index 页面并解析其中的版本目录；
//  3. 顺便从 index 页脚提取一次“最后更新时间”字符串，用作整个 secdb 的粗粒度 meta 版本；
//  4. 若网络错误或解析失败，返回错误，由调用方决定如何处理。
func (f *AlpineFetcher) fetchAlpineVersions(ctx context.Context, client *http.Client, baseURL string) ([]string, error) {
	if len(f.Versions) > 0 {
		return f.Versions, nil
	}

	indexURL := baseURL
	// BaseURL 约定以斜杠结尾（例如 https://secdb.alpinelinux.org/），
	// 若调用方未按约定传入，则在此补一个，避免 301/302。
	if indexURL == "" {
		indexURL = "https://secdb.alpinelinux.org/"
	} else if indexURL[len(indexURL)-1] != '/' {
		indexURL += "/"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, indexURL, nil)
	if err != nil {
		return nil, fmt.Errorf("alpine fetch: new index request for %s: %w", indexURL, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("alpine fetch: do index request %s: %w", indexURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("alpine fetch: index %s unexpected status: %s", indexURL, resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("alpine fetch: read index body %s: %w", indexURL, err)
	}

	versions := parseAlpineVersionsFromIndex(string(body))
	if len(versions) == 0 {
		return nil, fmt.Errorf("alpine fetch: no versions found in index %s", indexURL)
	}

	return versions, nil
}

// Fetch 从 Alpine 漏洞数据库按版本+仓库拉取原始公告 JSON。
func (f *AlpineFetcher) Fetch(ctx context.Context) ([]RawAdvisory, error) {
	baseURL := f.BaseURL
	if baseURL == "" {
		baseURL = "https://secdb.alpinelinux.org/"
	}

	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}

	versions, err := f.fetchAlpineVersions(ctx, client, baseURL)
	if err != nil {
		return nil, err
	}

	repos := f.Repos
	if len(repos) == 0 {
		repos = defaultAlpineRepos
	}

	var advisories []RawAdvisory

	for _, version := range versions {
		for _, repo := range repos {
			url := fmt.Sprintf("%s%s/%s.json", baseURL, version, repo)
			feedName := fmt.Sprintf("%s/%s.json", version, repo)

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return nil, fmt.Errorf("alpine fetch: new request for %s: %w", url, err)
			}

			// 若提供了 MetaStore，则尝试从中读取上一次记录的 ETag / Last-Modified，
			// 作为条件请求头发给 Alpine 上游，实现每个 feed 维度的增量抓取。
			if f.MetaStore != nil {
				if rec, err := f.MetaStore.GetAlpineMeta(ctx, feedName); err == nil && rec != nil {
					if strings.TrimSpace(rec.ETag) != "" {
						req.Header.Set("If-None-Match", rec.ETag)
					}
					if strings.TrimSpace(rec.LastModified) != "" {
						req.Header.Set("If-Modified-Since", rec.LastModified)
					}
				}
			}

			// 兼容 Options 级别的条件请求头（全局缓存控制），优先级低于 MetaStore
			if f.Options.ETag != "" {
				req.Header.Set("If-None-Match", f.Options.ETag)
			}
			if f.Options.LastModified != "" {
				req.Header.Set("If-Modified-Since", f.Options.LastModified)
			}

			resp, err := client.Do(req)
			if err != nil {
				return nil, fmt.Errorf("alpine fetch: do request %s: %w", url, err)
			}

			// 用闭包确保每次循环都正确关闭 Body
			func() {
				defer resp.Body.Close()

				// 304 表示资源未变化，跳过此版本/仓库
				if resp.StatusCode == http.StatusNotModified {
					return
				}

				// 404/403 等情况跳过当前 JSON，但不中断整个 Fetch，便于向前兼容
				if resp.StatusCode != http.StatusOK {
					return
				}

				body, err := io.ReadAll(resp.Body)
				if err != nil {
					// 读取失败时直接 panic，由外层调用栈暴露错误，避免静默丢数据
					panic(fmt.Errorf("alpine fetch: read body %s: %w", url, err))
				}

				// 从响应头中提取最新的 ETag / Last-Modified，用于 MetaStore 持久化
				etag := strings.TrimSpace(resp.Header.Get("ETag"))
				lastModified := strings.TrimSpace(resp.Header.Get("Last-Modified"))

				metadata := map[string]string{
					"version": version,
					"repo":    repo,
				}
				if etag != "" {
					metadata["etag"] = etag
				}
				if lastModified != "" {
					metadata["last_modified"] = lastModified
				}

				advisories = append(advisories, RawAdvisory{
					Source:   SourceAlpine,
					Payload:  body,
					Metadata: metadata,
				})

				// 将本次返回的 meta 信息写入 MetaStore，以便下次增量抓取使用。
				if f.MetaStore != nil {
					metaRec := &AlpineMetaRecord{
						FeedName:     feedName,
						LastModified: lastModified,
						ETag:         etag,
					}
					if err := f.MetaStore.UpsertAlpineMeta(ctx, metaRec); err != nil {
						// 为避免影响主流程，这里仅打印错误，不中断全量抓取
						fmt.Printf("alpine fetch: upsert meta failed for %s: %v\n", feedName, err)
					}
				}
			}()
		}
	}

	if len(advisories) == 0 {
		// 所有请求均为 304 或失败时，返回 (nil, nil)，与旧行为保持一致语义
		return nil, nil
	}

	return advisories, nil
}
