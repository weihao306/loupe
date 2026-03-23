package vulndb

import (
	"context"
	"encoding/json"
	"fmt"

	"loupe/internal/fetcher"

	"gorm.io/gorm"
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
// Alpine 仅涉及AffectedPackage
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
						Ecosystem:         "alpine",
						VersionConstraint: "<" + fixedVersion,
						FixedVersion:      fixedVersion,
						OSFamily:          "alpine",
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
