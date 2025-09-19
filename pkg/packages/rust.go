package packages

type Rust struct {
	Name string   `json:"name"`
	Path string   `json:"path"`
	Deps []*Cargo `json:"deps"`
}

type Cargo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}
