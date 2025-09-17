package inspector

import (
	"context"

	"github.com/containerd/containerd"
	"github.com/docker/docker/client"
)

var (
	ctx = context.Background()
)

type DockerApi struct {
	client *client.Client
}

type ContainerdApi struct {
	client    *containerd.Client
	namespace string
}
