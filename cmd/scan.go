package cmd

import (
	"fmt"
	"loupe/common"
	"loupe/internal/app"
	"os"

	"github.com/spf13/cobra"
)

var scanDockerMode string

func scanCmd() *cobra.Command {
	scanCmd := &cobra.Command{
		Use:   "scan [flags]",
		Short: "Analyze an image (tar file or local docker image) and report vulnerability",
		Long: `scan analyzes container images from different sources and reports
vulnerabilities found in the image layers.

Supported image sources:
    - tar:    analyze a local OCI image tar file (saved by tools like "docker save")
    - docker: analyze an image managed by the local Docker daemon via docker.sock
    - containerd: analyze an image managed by the local containerd daemon via containerd.sock

For tar mode (default):
    - specify local image tar with -i, --input

For docker mode:
    - set --source=docker
    - specify image reference with --image (e.g. nginx:latest or nginx@sha256:...)
    - optionally override docker.sock path with --socket
    - optionally choose docker parse mode via --run-mode ("tar" or "direct")

For containerd mode:
    - set --source=containerd
    - specify image reference with --image (e.g. nginx:latest or nginx@sha256:...)
    - optionally override containerd.sock path with --socket
    - optionally specify namespace with --namespace (defaults to "default")
    - optionally choose containerd parse mode via --run-mode ("tar" or "direct")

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
					return fmt.Errorf("image is required for docker/containerd source, please specify with --image")
				}
			default:
				return fmt.Errorf("unsupported image source type: %s (supported: tar, docker, containerd)", imageSource)
			}

			req := &app.ScanRequest{
				ImageTarFile:    imageTarFile,
				DBPath:          dbPath,
				ReportFormat:    reportFormat,
				ImageSourceType: imageSourceTypeOrDefault(),
				ImageRef:        imageRef,
				DockerSocket:    runtimeSocket,
				RunMode:         scanDockerMode,
				Namespace:       containerdNamespace,
			}
			scanService := app.NewScanService()
			if err := scanService.Scan(req); err != nil {
				fmt.Fprintf(os.Stderr, "scan command failed: %v\n", err)
				return err
			}

			return nil
		},
	}
	// 输入/输出与数据库路径
	scanCmd.Flags().StringVarP(&imageTarFile, "input", "i", "", "path to local OCI/OCI-like image tar file")
	scanCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output format: table or json")
	scanCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")
	scanCmd.Flags().StringVarP(&imageSource, "source", "s", common.ImageSourceTypeTar, "image source type: tar (local tar file) or docker (local docker image via docker.sock)")
	scanCmd.Flags().StringVarP(&imageRef, "image", "I", "", "image reference for docker source, e.g. nginx:latest or nginx@sha256:...")
	scanCmd.Flags().StringVar(&runtimeSocket, "socket", "", "path to docker.sock for docker image source (optional, e.g. /var/run/docker.sock)")
	scanCmd.Flags().StringVarP(&scanDockerMode, "parse-mode", "m", "tar", "image parse mode when using --source=docker/containerd: tar (export to temp tar then parse) or direct (parse via Docker API without temp tar, not recommended for very large images due to high memory usage)")
	scanCmd.Flags().StringVarP(&containerdNamespace, "namespace", "n", "", "containerd namespace (optional, defaults to 'default' for containerd source)")

	return scanCmd
}
