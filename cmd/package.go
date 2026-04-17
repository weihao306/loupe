package cmd

import (
	"fmt"
	"loupe/common"
	"loupe/internal/app"
	"os"

	"github.com/spf13/cobra"
)

var pkgDockerMode string

func pkg() *cobra.Command {
	osPkgCmd := &cobra.Command{
		Use:   "package [flags]",
		Short: "Analyze an image (tar file or local docker image) and list installed OS packages",
		Long: `package analyzes container images from different sources and outputs
structured OS and installed package information.

Supported image sources:
	 - tar:    analyze a local OCI image tar file (saved by tools like "docker save")
	 - docker: analyze an image managed by the local Docker daemon via docker.sock

For tar mode (default):
	 - specify local image tar with -i, --input

For docker mode:
	 - set --source=docker
	 - specify image reference with --image (e.g. nginx:latest or nginx@sha256:...)
	 - optionally override docker.sock path with --socket
	 - optionally choose docker parse mode via --run-mode ("tar" or "direct")

The analysis result can be rendered as a human‑readable table or as JSON for
further processing.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// 根据 imageSourceType 分支处理不同镜像来源
			switch imageSource {
			case "", common.ImageSourceTypeTar:
				// 默认或显式指定 tar 模式，要求输入 tar 文件
				if imageTarFile == "" {
					return fmt.Errorf("input tar file is required, please specify with -i or --input")
				}
			case common.ImageSourceTypeDocker, common.ImageSourceTypeContainerd:
				// docker.sock 模式，要求 image 引用
				if imageRef == "" {
					return fmt.Errorf("image is required for docker source, please specify with --image")
				}
			default:
				return fmt.Errorf("unsupported image source type: %s (supported: tar, docker)", imageSource)
			}

			packages := app.NewPackagesService()
			req := &app.PackagesRequest{
				ImageTarFile:    imageTarFile,
				ReportFormat:    reportFormat,
				ImageSourceType: imageSourceTypeOrDefault(),
				ImageRef:        imageRef,
				RuntimeSocket:   runtimeSocket,
				RunMode:         pkgDockerMode,
			}
			if err := packages.Run(req); err != nil {
				fmt.Fprintf(os.Stderr, "packages command failed: %v\n", err)
				return err
			}

			return nil
		},
	}

	osPkgCmd.Flags().StringVarP(&imageTarFile, "input", "i", "", "path to local OCI/OCI-like image tar file")
	osPkgCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output format: table or json")
	osPkgCmd.Flags().StringVarP(&imageSource, "source", "s", common.ImageSourceTypeTar, "image source type: tar (local tar file) or docker (local docker image via docker.sock)")
	osPkgCmd.Flags().StringVarP(&imageRef, "image", "I", "", "image reference for docker source, e.g. nginx:latest or nginx@sha256:...")
	osPkgCmd.Flags().StringVar(&runtimeSocket, "socket", "", "path to docker.sock for docker image source (optional, e.g. /var/run/docker.sock)")
	osPkgCmd.Flags().StringVarP(&pkgDockerMode, "docker-mode", "m", "tar", "docker image parse mode when using --source=docker: tar (export to temp tar then parse) or direct (parse via Docker API without temp tar, not recommended for very large images due to high memory usage)")

	return osPkgCmd
}

// imageSourceTypeOrDefault 返回有效的镜像来源类型，默认使用 tar。
func imageSourceTypeOrDefault() string {
	if imageSource == "" {
		return common.ImageSourceTypeTar
	}
	return imageSource
}
