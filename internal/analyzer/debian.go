package analyzer

import "loupe/internal/extract"

type DebianAnalyzer struct {
	fs extract.FSView
}

func NewDebianAnanlyzer(fs extract.FSView) (*DebianAnalyzer, error) {
	return &DebianAnalyzer{fs: fs}, nil
}

func (d *DebianAnalyzer) Analyze() (*PackageResult, error) {
	return nil, nil
}
