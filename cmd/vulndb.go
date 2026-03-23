package cmd

import (
	"fmt"
	"loupe/internal/app"
	"os"

	"github.com/spf13/cobra"
)

func vulndb() *cobra.Command {
	vulndbCmd := &cobra.Command{
		Use:   "vulndb",
		Short: "Manage local vulnerability database",
		Long: `vulndb manages the local vulnerability database used for image vulnerability
scanning. It can fetch vulnerability data from remote sources (e.g. Alpine
security advisories, NVD/OSV in the future), import them into a local SQLite
database, and show basic statistics of the stored data.`,
	}

	initCmd := &cobra.Command{
		Use:   "init [flags]",
		Short: "Initialize the vulnerability database",
		RunE: func(cmd *cobra.Command, args []string) error {
			vulndb := app.NewVulnDBService()
			req := &app.VulnDBRequest{
				DBPath: dbPath,
			}
			if err := vulndb.Init(cmd.Context(), req); err != nil {
				fmt.Fprintf(os.Stderr, "vulndb command failed: %v\n", err)
				return err
			}
			return nil
		},
	}
	initCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")

	fetchCmd := &cobra.Command{
		Use:   "fetch [flags]",
		Short: "Fetch and import vulnerability data from remote source(s)",
		Long: `fetch retrieves vulnerability advisories from configured data sources (such as
Alpine security advisories) and imports them into a local SQLite database.
This command will prepares data for later image vulnerability scanning.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			vulndb := app.NewVulnDBService()
			req := &app.VulnDBRequest{
				DataSource: fetchSource,
				DBPath:     dbPath,
			}
			if err := vulndb.Fetch(cmd.Context(), req); err != nil {
				fmt.Fprintf(os.Stderr, "vulndb command failed: %v\n", err)
				return err
			}
			return nil
		},
	}
	fetchCmd.Flags().StringVarP(&fetchSource, "source", "s", "alpine", "vulnerability data source identifier (e.g. alpine, nvd, osv, all)")
	fetchCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")

	statsCmd := &cobra.Command{
		Use:   "stats [flags]",
		Short: "Show basic statistics of the vulnerability database",
		Long:  "stats outputs information such as the number of vulnerability entries and affected package entries in the given SQLite database.",
		RunE: func(cmd *cobra.Command, args []string) error {
			vulndb := app.NewVulnDBService()
			req := &app.VulnDBRequest{
				DBPath: dbPath,
			}
			if err := vulndb.Stats(cmd.Context(), req); err != nil {
				fmt.Fprintf(os.Stderr, "vulndb command failed: %v\n", err)
				return err
			}
			return nil
		},
	}
	statsCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")

	vulndbCmd.AddCommand(initCmd)
	vulndbCmd.AddCommand(fetchCmd)
	vulndbCmd.AddCommand(statsCmd)

	return vulndbCmd
}
