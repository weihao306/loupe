package parser

import (
	"context"
	"encoding/json"
	"fmt"

	"loupe/common"
	"loupe/internal/fetcher"
	"loupe/internal/logger"
	"loupe/internal/vulndb"

	"gorm.io/gorm"
)

type AlpineParser struct {
	f  fetcher.Fetcher
	db *gorm.DB
}

func NewAlpineParser(f fetcher.Fetcher, db *vulndb.DB) *AlpineParser {
	return &AlpineParser{
		f:  f,
		db: db.GetOrm(),
	}
}

// SecDB 顶层结构
type SecDB struct {
	ApkURL        string         `json:"apkurl"`
	Archs         []string       `json:"archs"`
	RepoName      string         `json:"reponame"`
	URLPrefix     string         `json:"urlprefix"`
	DistroVersion string         `json:"distroversion"`
	Packages      []SecDBPackage `json:"packages"`
}

// packages 数组中的每一项
type SecDBPackage struct {
	Pkg SecDBPkg `json:"pkg"`
}

// pkg 对象
type SecDBPkg struct {
	Name     string              `json:"name"`     // apk包名
	Secfixes map[string][]string `json:"secfixes"` // pkg_version: [CVE-XXX,CVE-XXX]，对应的是该版本已修复了哪些CVE
}

// Parse 将 AlpineFetcher 返回的 RawAdvisory 转换为统一的 Vulnerability / AffectedPackage 结构。
// Alpine 仅涉及AffectedPackage。与 NVD 不同，Alpine 的 secdb JSON 较小，这里仍然在内存中一次性
// 解析每个 JSON；若后续出现内存瓶颈，可在 fetcher 层改为按文件路径流式读取，再在此处做流式解析。
func (p *AlpineParser) Parse(ctx context.Context, outCh chan<- vulndb.AffectedPackage) error {
	rawAdvisories, err := p.f.Fetch(ctx)
	if err != nil {
		return err
	}

	if rawAdvisories == nil {
		return nil
	}

	for _, raw := range rawAdvisories {
		var secDB SecDB
		if err := json.Unmarshal(raw.Payload, &secDB); err != nil {
			version := raw.Metadata["version"]
			repo := raw.Metadata["repo"]
			logger.Error("[Alpine] unmarshal secdb advisory failed (version=%s repo=%s): %v", version, repo, err)
			continue
		}

		// secfixes: fixedVersion -> []CVE
		// 例如 "3.9.1-r0": ["CVE-2024-5171"] 表示 3.9.1-r0 及之后版本已修复这些 CVE，
		// 因此 <3.9.1-r0 的版本受影响。
		for _, pkg := range secDB.Packages {
			for fixedVersion, cves := range pkg.Pkg.Secfixes {
				for _, cve := range cves {
					ap := vulndb.AffectedPackage{
						VulnID:            cve,
						PackageName:       pkg.Pkg.Name,
						Ecosystem:         common.OSAlpine,
						VersionConstraint: "<" + fixedVersion,
						FixedVersion:      fixedVersion,
						OSFamily:          common.OSAlpine,
						OSVersion:         secDB.DistroVersion,
						Repository:        secDB.RepoName,
					}
					outCh <- ap
				}
			}
		}
	}

	return nil
}

// UpsertDB 将 fetch 数据写入 vulndb（仅 AffectedPackage，Alpine 暂无 Vulnerability 元数据）
//
// 写入策略：
//   - 采用 snapshot 模式：先删除 ecosystem = "alpine" 的所有记录，再写入本次全量数据；
//   - 为提升性能，按批次（batchSize）使用事务和批量 upsert，而不是每条单独开启事务。
func (p *AlpineParser) UpsertDB(ctx context.Context) error {
	items := make(chan vulndb.AffectedPackage, 1024)
	parseErrCh := make(chan error, 1)

	// 先删除所有 ecosystem = "alpine" 的 AffectedPackage，避免旧数据残留
	if err := p.db.WithContext(ctx).
		Where("ecosystem = ?", common.OSAlpine).
		Unscoped().
		Delete(&vulndb.AffectedPackage{}).
		Error; err != nil {
		return fmt.Errorf("[Alpine] hard delete old affected packages failed: %w", err)
	} else {
		fmt.Println("[Alpine] hard delete old affected packages")
		logger.Info("[Alpine] hard delete old affected packages")
	}

	// 并行启动解析协程，通过 items channel 向下游推送数据
	go func() {
		defer close(items)
		if err := p.Parse(ctx, items); err != nil {
			parseErrCh <- err
			return
		}
		parseErrCh <- nil
	}()

	const batchSize = 500
	batch := make([]vulndb.AffectedPackage, 0, batchSize)
	var total int

	flush := func(batchToFlush []vulndb.AffectedPackage) error {
		if len(batchToFlush) == 0 {
			return nil
		}

		// 单个批次事务，避免行级事务开销过大
		return p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Save(&batchToFlush).Error; err != nil {
				return fmt.Errorf("[Alpine] batch upsert affected_packages failed (batch=%d): %w", len(batchToFlush), err)
			}
			return nil
		})
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ap, ok := <-items:
			if !ok {
				// channel 关闭，冲刷最后一批
				if err := flush(batch); err != nil {
					return err
				}
				if err := <-parseErrCh; err != nil {
					return fmt.Errorf("[Alpine] parse failed: %w", err)
				}
				fmt.Printf("[Alpine] UpsertDB: streamed %d affected packages\n", total)
				return nil
			}

			batch = append(batch, ap)
			total++

			if len(batch) >= batchSize {
				if err := flush(batch); err != nil {
					return err
				}
				batch = batch[:0]
			}
		}
	}
}
