package inventory

import (
	"fmt"
	"loupe/internal/analyzer/alpine"
	"loupe/internal/extract"
)

type Builder struct {
	fs extract.FSView
}

func NewBuilder(fs extract.FSView) *Builder {
	return &Builder{fs: fs}
}

func (b *Builder) Build() (*Inventory, error) {
	osAnalyzer, err := alpine.NewAlpineAnalyzer(b.fs)
	if err != nil {
		return nil, fmt.Errorf("failed to build os analyzer: %w", err)
	}
	osResult, err := osAnalyzer.Detect()
	if err != nil {
		return nil, fmt.Errorf("failed to detect os info: %w", err)
	}

	pkgAnalyzer, _ := alpine.NewPackageAnalyzer(osAnalyzer)
	pkgResult, err := pkgAnalyzer.Analyze()
	if err != nil {
		// 包解析失败：返回 OS，packages 为空；交由上层决定 warning/错误
		return &Inventory{
			OS: OS{
				Name:    osResult.Name,
				Version: osResult.VersionID,
				ID:      osResult.ID,
				Family:  osResult.Family,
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
			Family:  osResult.Family,
			Pretty:  osResult.Pretty,
		},
		Packages: make([]Package, 0, len(pkgResult.Packages)),
	}
	for _, p := range pkgResult.Packages {
		inv.Packages = append(inv.Packages, Package{
			Name:    p.Name,
			Version: p.Version,
			Arch:    p.Arch,
			Type:    string(PkgTypeAPK),
			Source:  p.Origin,
		})
	}

	return inv, nil
}
