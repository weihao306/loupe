package cmd

import (
	"context"
	"fmt"
	"log"
	"loupe/config"
	"loupe/pkg/vulnlib"
	"strings"

	"github.com/spf13/cobra"
)

var (
	rootCmd = &cobra.Command{
		Use:   "loupe [OPTIONS]",
		Short: "container image analysis",
		Long:  `Loupe is a static container image analysis of vulnerabilities, support docker and containerd`,
	}

	tarFile       string
	ctrNamespace  string // containerd namespace
	kubeNamespace string // k8s namespace
	kubeconfig    string
	bearerToken   string
	serverHost    string
	outfile       string
	updateall     bool
	skipUpdate    bool
	engine        string
	insecure      bool
)

const versions = "v1.0.0"

func Execute() error {
	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information and qui",
		Args:  NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(versions)
		},
	}

	// Upgrade vulnerability database
	dataupgradeCmd := &cobra.Command{
		Use:   "update",
		Short: "Update vulnerability database",
		Args:  NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			ctx := config.Ctx
			ctx = context.WithValue(ctx, "reset", updateall)

			err := vulnlib.Fetch(ctx)
			if err != nil {
				log.Printf("Updating vulnerability database failed, error: %v", err)
			}

			log.Print(config.Green("Updating vulnerability database success"))
		},
	}

	dataupgradeCmd.Flags().BoolVarP(&updateall, "all", "a", false, "Reset the database")

	rootCmd.AddCommand(dataupgradeCmd)
	rootCmd.AddCommand(versionCmd)
	scan()

	return rootCmd.Execute()
}

func NoArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}

	if cmd.HasSubCommands() {
		return fmt.Errorf("%s", "\n"+strings.TrimRight(cmd.UsageString(), "\n"))
	}

	return fmt.Errorf("\"%s\" accepts no argument(s).\nSee '%s --help'.\n\nUsage:  %s\n\n%s",
		cmd.CommandPath(),
		cmd.CommandPath(),
		cmd.UseLine(),
		cmd.Short)
}
