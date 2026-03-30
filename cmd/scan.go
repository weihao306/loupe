package cmd

import "github.com/spf13/cobra"

func scanCmd() *cobra.Command {
	scanCmd := &cobra.Command{
		Use:   "scan [flags]",
		Short: "Analyze an OCI image tarball and report vulnerability",
	}
	scanCmd.Flags().StringVarP(&imageTarFile, "input", "i", "", "path to local OCI image tar files")
	scanCmd.Flags().StringVarP(&reportFormat, "output", "o", "table", "output format: table or json")
	scanCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")

	return scanCmd
}
