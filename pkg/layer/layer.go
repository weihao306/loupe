package layer

type Layer struct {
	Hash string `json:"hash"`
	Path string `json:"path"`
}

func (l *Layer) Integration(dir, layerHash string) error {
	return nil
}
