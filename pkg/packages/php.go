package packages

type PHP struct {
	Name  string     `json:"name"`
	Path  string     `json:"path"`
	Packs []*PHPPack `json:"packs"`
}

type PHPPack struct {
	Name      string `json:"name"`
	Component string `json:"component"`
	Version   string `json:"version"`
}
