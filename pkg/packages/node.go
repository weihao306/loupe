package packages

type NPM struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Node struct {
	Version string `json:"version"`
	NPMS    []*NPM `json:"NPMS"`
}
