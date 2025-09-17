package inspector

import (
	"io"
	"log"
	"loupe/config"
	"strings"

	"github.com/docker/docker/api/types/image"
)

func (da *DockerApi) GetImageName(imageID string) ([]io.ReadCloser, error) { // imageID可能是镜像名(标签)，也可能是镜像id
	var imageList []string

	images, err := da.client.ImageList(ctx, image.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, image := range images {
		// 检查镜像ID是否匹配（通常比较短ID或部分ID）
		shortImageID := strings.TrimPrefix(image.ID, "sha256:")
		if len(shortImageID) > 12 {
			shortImageID = shortImageID[:12] // 通常取前12位作为短ID
		}

		// 如果关键字是镜像ID的一部分（无论是长ID还是短ID）
		if strings.Contains(image.ID, imageID) || strings.Contains(shortImageID, imageID) {
			imageList = append(imageList, image.ID)
			continue // 如果ID已匹配，无需再检查RepoTags
		}

		// 检查镜像的仓库标签（RepoTags）是否包含关键字
		for _, repoTag := range image.RepoTags {
			if strings.Contains(repoTag, imageID) {
				imageList = append(imageList, image.ID)
				break // 同一个镜像只需匹配一次RepoTags即可
			}
		}
	}
	log.Print(config.Green("Searching for image"))
	fileio, err := da.client.ImageSave(ctx, imageList)
	if err != nil {
		return nil, err
	}

	return []io.ReadCloser{fileio}, nil
}
