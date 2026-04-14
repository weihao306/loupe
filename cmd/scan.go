package cmd

import (
	"fmt"
	"loupe/common"
	"loupe/internal/app"
	"os"

	"github.com/spf13/cobra"
)

func scanCmd() *cobra.Command {
	scanCmd := &cobra.Command{
		Use:   "scan [flags]",
		Short: "Analyze an OCI image tarball and report vulnerability",
		RunE: func(cmd *cobra.Command, args []string) error {
			// 根据 imageSourceType 分支处理不同镜像来源
			switch imageSourceType {
			case "", common.ImageSourceTypeTar:
				if imageTarFile == "" {
					return fmt.Errorf("input tar file is required, please specify with -i or --input")
				}
			case common.ImageSourceTypeDocker:
				if imageRef == "" {
					return fmt.Errorf("image ref is required for docker source, please specify with --image-ref")
				}
			default:
				return fmt.Errorf("unsupported image source type: %s (supported: tar, docker)", imageSourceType)
			}

			req := &app.ScanRequest{
				ImageTarFile:    imageTarFile,
				DBPath:          dbPath,
				ReportFormat:    reportFormat,
				ImageSourceType: imageSourceTypeOrDefault(),
				ImageRef:        imageRef,
				DockerSocket:    dockerSocketPath,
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
	scanCmd.Flags().StringVarP(&imageTarFile, "input", "i", "", "path to local OCI image tar files")
	scanCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output format: table or json")
	scanCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")
	// 新增镜像来源相关参数
	scanCmd.Flags().StringVar(&imageSourceType, "image-source", common.ImageSourceTypeTar, "image source type: tar or docker")
	scanCmd.Flags().StringVar(&imageRef, "image-ref", "", "image reference for docker source, e.g. nginx:latest or nginx@sha256:...")
	scanCmd.Flags().StringVar(&dockerSocketPath, "docker-socket", "/var/run/docker.sock", "path to docker.sock for docker image source")

	return scanCmd
}
