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
		Long:  `Loupe is a static analysis toolkit for container images.`,
	}
	// Global flags shared by subcommands
	imageTarFile     string // 输入的 OCI 镜像 tar 文件路径（本地文件系统）
	reportFormat     string // 软件包清单输出格式（json/table）
	imageSourceType  string // 镜像来源类型：tar 或 docker
	imageRef         string // docker 镜像引用：image:tag 或 image@digest
	dockerSocketPath string // docker.sock 路径

	// 全局 debug 开关（通过 flag 控制）
	debug bool
)

const versions = "0.4.0"

func Execute() error {
	// 根命令统一处理 logger 初始化（含 --debug 开关）
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		cfg := logger.DefaultConfig
		if debug {
			cfg.Debug = true
		}
		if err := logger.Init(cfg); err != nil {
			return fmt.Errorf("failed to init logger: %w", err)
		}
		return nil
	}

	// 全局 flag：--debug
	rootCmd.PersistentFlags().BoolVar(&debug, "debug", false, "enable debug logging")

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
	rootCmd.AddCommand(scanCmd())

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
