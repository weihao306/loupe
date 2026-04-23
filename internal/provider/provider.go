package provider

import (
	"fmt"
	"io"
	"loupe/common"
)

// LayerMeta 描述单个镜像 layer 元数据，由具体 provider 实现填充。
type LayerMeta struct {
	Digest    string
	Index     int
	MediaType string
}

// ImageProvider 抽象镜像访问接口，提供 layer 列表与按 layer 打开的能力。
type ImageProvider interface {
	Layers() ([]LayerMeta, error)
	OpenLayer(LayerMeta) (io.ReadCloser, error)
}

type Args struct {
	TarPath   string
	ImageRef  string
	Socket    string
	RunMode   string // "tar"（默认，落盘再解析）或 "direct"（直接通过 docker API 按层解析）
	Namespace string // containerd namespace
}

func NewImageProvider(iType string, args Args) (ImageProvider, error) {
	switch iType {
	case common.ImageSourceTypeTar:
		return NewTarProvider(args)
	case common.ImageSourceTypeDocker:
		return NewDockerProvider(args)
	case common.ImageSourceTypeContainerd:
		return NewContainerdProvider(args)
	default:
		return nil, fmt.Errorf("unsupported input type")
	}
}

type DockerImageManifest struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type DockerImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		Env        []string `json:"Env"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
	} `json:"config"`
	RootFS struct {
		Type   string   `json:"type"`
		Layers []string `json:"layers"`
	} `json:"rootfs"`
	History []struct {
		Created    string `json:"created"`
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer,omitempty"`
	} `json:"history"`
	Created string `json:"created"`
}

// OCI Descriptor
type OCIDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
	} `json:"platform,omitempty"`
}

// OCI Image Index（index.json）
type OCIImageIndex struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Manifests     []OCIDescriptor   `json:"manifests"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// OCI Image Manifest
type OCIImageManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        OCIDescriptor     `json:"config"`
	Layers        []OCIDescriptor   `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// OCI Image Config（application/vnd.oci.image.config.v1+json）
type OCIImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		User         string              `json:"User,omitempty"`
		Env          []string            `json:"Env,omitempty"`
		Entrypoint   []string            `json:"Entrypoint,omitempty"`
		Cmd          []string            `json:"Cmd,omitempty"`
		WorkingDir   string              `json:"WorkingDir,omitempty"`
		Labels       map[string]string   `json:"Labels,omitempty"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
		Volumes      map[string]struct{} `json:"Volumes,omitempty"`
	} `json:"config"`
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
	History []struct {
		Created    string `json:"created,omitempty"`
		Author     string `json:"author,omitempty"`
		CreatedBy  string `json:"created_by,omitempty"`
		Comment    string `json:"comment,omitempty"`
		EmptyLayer bool   `json:"empty_layer,omitempty"`
	} `json:"history,omitempty"`
}
