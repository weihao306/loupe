package inspector

import (
	"context"
	"io"
	"log"
	"loupe/config"
	"os"

	"github.com/containerd/containerd"
	"github.com/docker/docker/client"
)

func GetTarFromID(ctx context.Context, ID string) ([]io.ReadCloser, error) {

	engine := ctx.Value(config.CTX_ENGINE).(string)
	switch engine {
	case config.ENGINE_DOCKER:
		return TarFromDocker(ctx, ID)
	case config.ENGINE_CONTAINERD:
		return TarFromContainerd(ctx, ID)
	}

	return nil, nil
}

func TarFromDocker(ctx context.Context, ID string) ([]io.ReadCloser, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		log.Printf("Failed to init docker client: %v", err)
		return nil, err
	}
	c := DockerApi{
		client: cli,
	}
	defer c.client.Close()

	var tarFile []io.ReadCloser
	if ctx.Value(config.CTX_TAR_TYPE) == "image" {
		tarFile, err = c.GetImageName(ID)
		if err != nil {
			log.Printf("get image error: %v", err)
		}
	}
	return tarFile, nil
}

func TarFromContainerd(ctx context.Context, ID string) ([]io.ReadCloser, error) {
	socketPath := os.Getenv("CONTAINERD_SOCK")
	if socketPath == "" {
		socketPath = "/run/containerd/containerd.sock" // 默认地址
	}

	client, err := containerd.New(socketPath)
	if err != nil {
		log.Printf("Failed to init containerd client: %v\n", err)
	}
	defer client.Close()

	c := ContainerdApi{
		client:    client,
		namespace: ctx.Value(config.ARG_NAMESPACE).(string),
	}

	var tarFile []io.ReadCloser
	if ctx.Value(config.CTX_TAR_TYPE) == "image" {
		tarFile, err = c.GetImageName(ID)
		if err != nil {
			log.Printf("get image error: %v", err)
		}
	}
	return tarFile, nil
}
