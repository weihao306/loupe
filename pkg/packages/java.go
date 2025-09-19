package packages

type JAVA struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Jars []*Jar `json:"jars"`
}

type Jar struct {
	Name    string
	Version string
}
