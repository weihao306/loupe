package inventory

import (
	"fmt"

	"loupe/common"
	"loupe/internal/analyzer"
	"loupe/internal/extract"
)

type Builder struct {
	fs extract.FSView
}

func NewBuilder(fs extract.FSView) *Builder {
	return &Builder{fs: fs}
}

func (b *Builder) Build() (*Inventory, error) {
	osResult, err := analyzer.DetectOS(b.fs)
	if err != nil {
		return nil, fmt.Errorf("failed to detect os info: %w", err)
	}

	pkgAnalyzer, err := analyzer.NewAnalyzerFactory(osResult, b.fs)
	if err != nil {
		return nil, fmt.Errorf("failed to create package analyzer: %w", err)
	}
	pkgResult, err := pkgAnalyzer.Analyze()
	if err != nil {
		// 包解析失败：返回 OS，packages 为空；交由上层决定 warning/错误
		return &Inventory{
			OS: OS{
				Name:    osResult.Name,
				Version: osResult.VersionID,
				ID:      osResult.ID,
				Pretty:  osResult.Pretty,
			},
			Packages: nil,
		}, fmt.Errorf("analyze packages: %w", err)
	}
	inv := &Inventory{
		OS: OS{
			Name:    osResult.Name,
			Version: osResult.VersionID,
			ID:      osResult.ID,
			Pretty:  osResult.Pretty,
		},
		Packages: make([]Package, 0, len(pkgResult.Packages)),
	}
	pkgType := DetectPkgType(osResult.ID)
	for _, p := range pkgResult.Packages {
		inv.Packages = append(inv.Packages, Package{
			Name:    p.Name,
			Version: p.Version,
			Type:    string(pkgType),
			Arch:    p.Arch,
			Source:  p.Origin,
		})
	}

	return inv, nil
}

func DetectPkgType(osId string) PackageType {
	switch osId {
	case common.OSAlpine:
		return PkgTypeAPK
	case common.OSDebian:
		return PkgTypeDeb
	default:
		return ""
	}
}
