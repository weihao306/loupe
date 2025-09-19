package packages

type MOD struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Version string `json:"version"`
}

type GOBIN struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Deps []*MOD `json:"deps"`
}
