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
			if imageTarFile == "" {
				return fmt.Errorf("input tar file is required, please specify with -i or --input")
			}

			packages := app.NewPackagesService()
			req := &app.PackagesRequest{
				ImageTarFile:    imageTarFile,
				ReportFormat:    reportFormat,
				ImageSourceType: common.ImageSourceTypeTar,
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

	return osPkgCmd
}
