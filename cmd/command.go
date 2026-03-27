package cmd

import (
	"fmt"
	"loupe/internal/logger"
	"strings"

	"github.com/spf13/cobra"
)

var (
	rootCmd = &cobra.Command{
		Use:   "loupe",
		Short: "Static container image analyzer and vulnerability tooling",
		Long: `Loupe is a static analysis toolkit for container images.

Phase 0 focuses on analyzing a local OCI image tar and 
producing a structured OS and installed package inventory.

Phase 1 adds tooling to fetch and manage a local vulnerability database used
for later image vulnerability scanning.`,
	}
	// Global flags shared by subcommands
	// Phase 0: packages command
	imageTarFile string // 输入的 OCI 镜像 tar 文件路径（本地文件系统）
	reportFormat string // 软件包清单输出格式（json/table）
)

const versions = "0.0.2"

func Execute() error {
	if err := logger.Init(logger.DefaultConfig); err != nil {
		fmt.Printf("failed to init logger: %v\n", err)
		return err
	}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information and quit",
		Args:  NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(versions)
		},
	}

	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(pkg())
	rootCmd.AddCommand(vulndb())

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
