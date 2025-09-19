package analyzer

import "loupe/pkg/inspector"

type Scanner struct {
	DApi           inspector.DockerApi
	VulnContainers []*container

	EngineVersion string
	ServerVersion string
}

type container struct {
	ContainerID   string
	ContainerName string
	Status        string
	NodeName      string

	// For kubernetes
	Namepsace string
	Threats   []*threat
}

type threat struct {
	Param string
	Value string
	Type  string

	Describe  string
	Severity  string
	Reference string
}
