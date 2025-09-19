package packages

type Python struct {
	Version   string `json:"version"`
	SitePacks []*PIP `json:"SitePacks"`
	SitePath  string `json:"sitePath"`
}

type PIP struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}
