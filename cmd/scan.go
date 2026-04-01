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
			if imageTarFile == "" {
				return fmt.Errorf("input tar file is required, please specify with -i or --input")
			}
			req := &app.ScanRequest{
				ImageTarFile:    imageTarFile,
				DBPath:          dbPath,
				ReportFormat:    reportFormat,
				ImageSourceType: common.ImageSourceTypeTar,
			}
			scanService := app.NewScanService()
			if err := scanService.Scan(req); err != nil {
				fmt.Fprintf(os.Stderr, "scan command failed: %v\n", err)
				return err
			}

			return nil
		},
	}
	scanCmd.Flags().StringVarP(&imageTarFile, "input", "i", "", "path to local OCI image tar files")
	scanCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output format: table or json")
	scanCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")

	return scanCmd
}
