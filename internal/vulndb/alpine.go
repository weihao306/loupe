package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"loupe/common"
	"loupe/internal/fetcher"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type AlpineParser struct {
	f  *fetcher.AlpineFetcher
	db *gorm.DB
}

func NewAlpineParser(f *fetcher.AlpineFetcher, db *DB) *AlpineParser {
	return &AlpineParser{
		f:  f,
		db: db.orm,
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
func (p *AlpineParser) Parse(ctx context.Context, options fetcher.Options) (vs []Vulnerability, as []AffectedPackage, err error) {
	rawAdvisories, err := p.f.Fetch(ctx, options)
	if err != nil {
		return nil, nil, err
	}

	if rawAdvisories == nil {
		return nil, nil, nil
	}

	for _, raw := range rawAdvisories {
		var secDB SecDB
		if err := json.Unmarshal(raw.Payload, &secDB); err != nil {
			fmt.Printf("ERROR: unmarshal alpine secdb advisory failed: %v\n", err)
			continue
		}

		// secfixes: fixedVersion -> []CVE
		// 例如 "3.9.1-r0": ["CVE-2024-5171"] 表示 3.9.1-r0 及之后版本已修复这些 CVE，
		// 因此 <3.9.1-r0 的版本受影响。
		for _, pkg := range secDB.Packages {
			for fixedVersion, cves := range pkg.Pkg.Secfixes {
				for _, cve := range cves {
					ap := AffectedPackage{
						VulnID:            cve,
						PackageName:       pkg.Pkg.Name,
						Ecosystem:         common.OSAlpine,
						VersionConstraint: "<" + fixedVersion,
						FixedVersion:      fixedVersion,
						OSFamily:          common.OSAlpine,
						OSVersion:         secDB.DistroVersion,
						Repository:        secDB.RepoName,
					}
					as = append(as, ap)
				}
			}
		}
	}

	return vs, as, nil
}

// UpsertDB 将 fetch 数据写入 vulndb（仅 AffectedPackage，Alpine 暂无 Vulnerability 元数据）
func (p *AlpineParser) UpsertDB(ctx context.Context, options fetcher.Options) error {
	_, as, err := p.Parse(ctx, options)
	if err != nil {
		return fmt.Errorf("parse alpine advisories failed: %w", err)
	}

	// 没有数据就直接返回
	if len(as) == 0 {
		return nil
	}

	// 使用事务批量 upsert
	return p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, ap := range as {
			if err := tx.Save(&ap).Error; err != nil {
				return fmt.Errorf("upsert affected_package failed (vuln=%s pkg=%s): %w",
					ap.VulnID, ap.PackageName, err)
			}
		}
		return nil
	})
}

// GetAlpineMeta 查询指定 feed 的 SourceMetaVersion 记录（Source 固定为 "alpine"）。
func (db *DB) GetAlpineMeta(ctx context.Context, feedName string) (*SourceMetaVersion, error) {
	var meta SourceMetaVersion
	if err := db.orm.WithContext(ctx).
		Where("source = ? AND feed_name = ?", "alpine", feedName).
		First(&meta).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get Alpine meta failed (feed=%s): %w", feedName, err)
	}
	return &meta, nil
}

// UpsertAlpineMeta 插入或更新指定 feed 的 SourceMetaVersion 记录（Source 固定为 "alpine"）。
func (db *DB) UpsertAlpineMeta(ctx context.Context, meta *SourceMetaVersion) error {
	if meta == nil || strings.TrimSpace(meta.FeedName) == "" {
		return fmt.Errorf("empty Alpine meta feed name")
	}
	meta.Source = common.OSAlpine

	// 使用 (source, feed_name) 作为唯一键做真正的 UPSERT。
	if err := db.orm.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "source"}, {Name: "feed_name"}},
			DoUpdates: clause.AssignmentColumns([]string{"last_modified", "checksum", "updated_at"}),
		}).
		Create(meta).Error; err != nil {
		return fmt.Errorf("upsert Alpine meta failed (feed=%s): %w", meta.FeedName, err)
	}
	return nil
}

// alpineMetaStoreAdapter 将 DB 的 SourceMetaVersion 封装成 fetcher.AlpineMetaStore
type alpineMetaStoreAdapter struct {
	db *DB
}

// NewAlpineMetaStore 对外提供一个 fetcher.AlpineMetaStore 实现
func NewAlpineMetaStore(db *DB) fetcher.AlpineMetaStore {
	return &alpineMetaStoreAdapter{db: db}
}

// GetAlpineMeta 实现 fetcher.AlpineMetaStore 接口，从 DB 读取并转换成 AlpineMetaRecord
func (a *alpineMetaStoreAdapter) GetAlpineMeta(ctx context.Context, feedName string) (*fetcher.AlpineMetaRecord, error) {
	meta, err := a.db.GetAlpineMeta(ctx, feedName)
	if err != nil || meta == nil {
		return nil, err
	}
	return &fetcher.AlpineMetaRecord{
		FeedName:     meta.FeedName,
		LastModified: meta.LastModified,
		ETag:         meta.Checksum,
	}, nil
}

// UpsertAlpineMeta 实现 fetcher.AlpineMetaStore 接口，将 AlpineMetaRecord 写入 DB
func (a *alpineMetaStoreAdapter) UpsertAlpineMeta(ctx context.Context, rec *fetcher.AlpineMetaRecord) error {
	if rec == nil {
		return fmt.Errorf("nil Alpine meta record")
	}

	meta := &SourceMetaVersion{
		FeedName:     rec.FeedName,
		LastModified: rec.LastModified,
		Checksum:     rec.ETag,
	}
	return a.db.UpsertAlpineMeta(ctx, meta)
}
