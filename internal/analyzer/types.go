package analyzer

type OSResult struct {
	Name      string // "Alpine Linux"
	ID        string // from ID or fallback "alpine"
	VersionID string // e.g., "3.19.1"
	Pretty    string // optional PRETTY_NAME or assembled
	Family    string // "alpine"
}

type PackageInfo struct {
	Name    string
	Version string
	Arch    string
	Origin  string // repository/origin if available
	// InstalledSize, InstallTime 可后续补充
}

type PackageResult struct {
	Packages []PackageInfo
}

type OSAnalyzer interface {
	Detect() (*OSResult, error)
}

type PackageAnalyzer interface {
	Analyze() (*PackageResult, error)
}
