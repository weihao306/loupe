package cmd

import (
	"fmt"
	"loupe/common"
	"loupe/internal/app"
	"os"

	"github.com/spf13/cobra"
)

func pkg() *cobra.Command {
	osPkgCmd := &cobra.Command{
		Use:   "package [flags]",
		Short: "Analyze an OCI image tarball and list installed OS packages",
		Long: `packages analyzes a local OCI image tar file and outputs
structured OS and installed package information. The result can be rendered as a
human‑readable table or as JSON for further processing.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// 根据 imageSourceType 分支处理不同镜像来源
			switch imageSourceType {
			case "", common.ImageSourceTypeTar:
				// 默认或显式指定 tar 模式，要求输入 tar 文件
				if imageTarFile == "" {
					return fmt.Errorf("input tar file is required, please specify with -i or --input")
				}
			case common.ImageSourceTypeDocker:
				// docker.sock 模式，要求 imageRef
				if imageRef == "" {
					return fmt.Errorf("image ref is required for docker source, please specify with --image-ref")
				}
			default:
				return fmt.Errorf("unsupported image source type: %s (supported: tar, docker)", imageSourceType)
			}

			packages := app.NewPackagesService()
			req := &app.PackagesRequest{
				ImageTarFile:    imageTarFile,
				ReportFormat:    reportFormat,
				ImageSourceType: imageSourceTypeOrDefault(),
				ImageRef:        imageRef,
				DockerSocket:    dockerSocketPath,
			}
			if err := packages.Run(req); err != nil {
				fmt.Fprintf(os.Stderr, "packages command failed: %v\n", err)
				return err
			}

			return nil
		},
	}

	osPkgCmd.Flags().StringVarP(&imageTarFile, "input", "i", "", "path to local OCI image tar files")
	osPkgCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output format: table or json")
	osPkgCmd.Flags().StringVarP(&imageSourceType, "image-source", "s", common.ImageSourceTypeTar, "image source type: tar or docker")
	osPkgCmd.Flags().StringVarP(&imageRef, "image-ref", "r", "", "image reference for docker source, e.g. nginx:latest or nginx@sha256:...")
	osPkgCmd.Flags().StringVar(&dockerSocketPath, "docker-socket", "/var/run/docker.sock", "path to docker.sock for docker image source")

	return osPkgCmd
}

// imageSourceTypeOrDefault 返回有效的镜像来源类型，默认使用 tar。
func imageSourceTypeOrDefault() string {
	if imageSourceType == "" {
		return common.ImageSourceTypeTar
	}
	return imageSourceType
}
