package inventory

type OSType string

const (
	OSFamilyAlpine OSType = "alpine"
)

type PackageType string

const (
	PkgTypeAPK PackageType = "apk"
)

type OS struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	ID      string `json:"id"`
	Family  string `json:"family"`
	IDLike  string `json:"id_like,omitempty"` // 预留，暂不填
	Pretty  string `json:"pretty,omitempty"`
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
	Type    string `json:"type"`               // 固定 "apk" for now
	Source  string `json:"source,omitempty"`   // origin/repo
	LayerID string `json:"layer_id,omitempty"` // 预留
}

type Inventory struct {
	OS       OS        `json:"os"`
	Packages []Package `json:"packages"`
}
