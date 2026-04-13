package cmd

import (
	"fmt"
	"loupe/internal/app"
	"os"

	"github.com/spf13/cobra"
)

var (
	vulndbSkipDownload bool
	fetchSource        string // 漏洞数据源标识（例如 alpin,nvd,debian, ubuntu, redhat）
	dbPath             string // 漏洞数据库路径（SQLite 文件）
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
This command will prepares data for later image vulnerability scanning.
Now data sources include nvd,alpine,debian,redhat`,
		RunE: func(cmd *cobra.Command, args []string) error {
			vulndb := app.NewVulnDBService()
			req := &app.VulnDBRequest{
				DataSource:    fetchSource,
				DBPath:        dbPath,
				SkipDownloads: vulndbSkipDownload,
			}
			if err := vulndb.Fetch(cmd.Context(), req); err != nil {
				fmt.Fprintf(os.Stderr, "vulndb command failed: %v\n", err)
				return err
			}
			return nil
		},
	}
	fetchCmd.Flags().StringVarP(&fetchSource, "source", "s", "nvd", "vulnerability data source identifier (e.g. alpine, nvd, debian, redhat)")
	fetchCmd.Flags().StringVarP(&dbPath, "database", "d", "vuln.db", "path to SQLite file used to store vulnerability data")
	fetchCmd.Flags().BoolVar(&vulndbSkipDownload, "skip-download", false, "skip downloading data and only parse existing local data files")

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
