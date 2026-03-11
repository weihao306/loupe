package cmd

import (
	"loupe/internal/app"

	"github.com/spf13/cobra"
)

func os_pkg() *cobra.Command {
	osPkgCmd := &cobra.Command{
		Use:   "os_pkg [flags]",
		Short: "List OS package information from container image",
		Long:  "os_pkg analyzes an OCI image tarball and lists OS package information.",
		Run: func(cmd *cobra.Command, args []string) {
			packages := app.NewPackagesService()
			req := &app.PackagesRequest{
				InputTarFile: tarFile,
				ReportFormat: reportFormat,
			}
			packages.Run(req)
		},
	}

	osPkgCmd.Flags().StringVarP(&tarFile, "input", "i", "", "oci image tar file")
	osPkgCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output report type (json or table)")

	return osPkgCmd
}
