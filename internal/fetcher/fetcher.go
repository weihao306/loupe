package fetcher

import (
	"context"
	"fmt"
	"loupe/common"
	"loupe/internal/vulndb"
	"time"
)

// SourceID 表示漏洞数据源标识，例如 "alpine"、"nvd"、"osv"。
type SourceID string

// Options 表示从远端漏洞数据源拉取数据时的通用参数。
type Options struct {
	SkipDownloads bool // 是否跳过数据下载
	// Since 表示只希望获取在该时间点之后更新的公告。
	// 如果上游数据源不支持增量查询，实现可以选择忽略该字段。
	Since *time.Time

	StartIndex int // 分页参数
	PageSize   int

	// ETag / LastModified 用于 HTTP 缓存校验，一般按“数据源 + URL”维度持久化。
	// 具体实现可以选择通过 RawAdvisory.Metadata 返回更新后的值。
	ETag         string
	LastModified string
}

// RawAdvisory 表示从上游漏洞数据源获取的一条“原始公告”记录。
type RawAdvisory struct {
	// Source 表示该公告来自哪个上游数据源。
	Source SourceID

	// Payload 是上游返回的原始响应体内容，例如 JSON、YAML 或 XML。
	Payload []byte

	// Metadata 存放与该公告或请求相关的元信息，例如：
	// - etag / last-modified；
	// - 分页游标；
	// - 其他与具体实现相关的 Hint。
	Metadata map[string]string
}

// Fetcher 是所有漏洞数据源实现需要满足的最小接口。
type Fetcher interface {
	// Fetch 从上游数据源拉取一批原始漏洞公告。
	Fetch(ctx context.Context) ([]RawAdvisory, error)
}

func NewFetcher(vulnSource string, options Options, db *vulndb.DB) (Fetcher, error) {
	switch vulnSource {
	case common.VulnSourceAlpine:
		return NewAlpineFetcher(options, db), nil
	case common.VulnSourceNVD:
		return NewNVDFetcher(options, db), nil
	case common.VulnSourceDebian:
		return NewDebianFetcher(options, db), nil
	case common.VulnSourceUbuntu:
		return NewUbuntuFetcher(options, db), nil
	case common.VulnSourceRedhat:
		return NewRedhatFetcher(options, db), nil
	default:
		return nil, fmt.Errorf("unsupported vuln source: %s", vulnSource)
	}
}
