package cmd

import (
	"context"
	"fmt"
	"io"
	"log"
	"loupe/config"
	"loupe/internal"
	"loupe/pkg/inspector"
	"os"

	"github.com/spf13/cobra"
)

func scan() {
	scanCmd := &cobra.Command{
		Use:   "scan [engine] [OPTIONS]",
		Short: `Container scan`,
		Long: `Examples:
  # Scan a docker container image
  $ loupe scan -e docker image nginx:latest

  # Scan a containerd container image
  $ loupe scan -e containerd -n k8s.io image nginx:latest

  # Scan a container image with specific host, Obtain host through environment variables
  $ DOCKER_HOST=<XXX> loupe scan -e docker image nginx:latest
  $ CONTAINER_SOCK=<XXX> loupe scan -e containerd image nginx:latest

  # Scan a container image from a tar archive
  $ loupe scan image -f python.tar
 
  # Scan a running container
  $ loupe scan container nginx1

  # Scan a exported container from a tar archive
  $ loupe scan container -f nginx.tar

  # Scan a filesystem
  $ loupe scan fs filepath/
  
  # If you need to specify the directory for storing vulnerability data, you can set it via environment variables
  $ LOUPE_DATA=<XXX> loupe scan -e docker image nginx:latest`}

	imageCheck := &cobra.Command{
		Use:   "image",
		Short: "input from image",
		Run: func(cmd *cobra.Command, args []string) {

			ctx := config.Ctx
			ctx = context.WithValue(ctx, config.CTX_TAR_TYPE, "image")
			ctx = context.WithValue(ctx, config.CTX_OUTPUT, outfile)
			ctx = context.WithValue(ctx, config.CTX_SKIP_UPDATE, skipUpdate)
			ctx = context.WithValue(ctx, config.CTX_ENGINE, engine)
			ctx = context.WithValue(ctx, config.CTX_NAMESPACE, ctrNamespace)

			// log.Printf("%s: %s, %s: %s, %s: %v, %s: %s, %s: %s",
			// 	config.ARG_TAR_TYPE, "image",
			// 	config.ARG_OUTPUT, outfile,
			// 	config.ARG_SKIP_UPDATE, skipUpdate,
			// 	config.ARG_ENGINE, engine,
			// 	config.ARG_NAMESPACE, ctrNamespace,
			// )

			if len(args) < 1 && tarFile == "" {
				fmt.Println("Require at least 1 argument.")
				os.Exit(1)
			}

			var tarIO []io.ReadCloser

			if tarFile == "" {
				var err error
				tarIO, err = inspector.GetTarFromID(ctx, args[0])

				if err != nil {
					os.Exit(1)
				}

			}

			if tarFile == "" && len(tarIO) < 1 {
				log.Printf("Cannot get tarfile. " +
					"Make sure that you have the right image ID " +
					"or use -f to get from tar file")
				return
			}
			internal.DoScan(ctx, tarFile, tarIO)
		},
	}

	containerCheck := &cobra.Command{
		Use:   "container",
		Short: "input from inspector",
		Run: func(cmd *cobra.Command, args []string) {

			ctx := config.Ctx
			ctx = context.WithValue(ctx, config.CTX_TAR_TYPE, "container")
			ctx = context.WithValue(ctx, config.CTX_OUTPUT, outfile)
			ctx = context.WithValue(ctx, config.CTX_SKIP_UPDATE, skipUpdate)
			ctx = context.WithValue(ctx, config.CTX_ENGINE, engine)
			ctx = context.WithValue(ctx, config.CTX_NAMESPACE, ctrNamespace)

			if len(args) < 1 && tarFile == "" {
				fmt.Println("Require at least 1 argument.")
				os.Exit(1)
			}

			var tarIO []io.ReadCloser

			if tarFile == "" {
				var err error
				tarIO, err = inspector.GetTarFromID(ctx, args[0])

				if err != nil {
					os.Exit(1)
				}

			}

			if tarFile == "" && len(tarIO) < 1 {
				log.Printf("Cannot get tarfile. " +
					"Make sure that you have the right container ID" +
					"or use -f to get from tar file")
				return
			}

			internal.DoScan(ctx, tarFile, tarIO)
		},
	}

	fileSystemCheck := &cobra.Command{
		Use:   "fs",
		Short: "input from path of filesystem",
		Run: func(cmd *cobra.Command, args []string) {
			ctx := config.Ctx
			ctx = context.WithValue(ctx, config.CTX_TAR_TYPE, "filesystem")
			ctx = context.WithValue(ctx, config.CTX_OUTPUT, outfile)
			ctx = context.WithValue(ctx, config.CTX_SKIP_UPDATE, skipUpdate)

			if len(args) < 1 {
				fmt.Println("Require path of filesystem.")
				os.Exit(1)
			}

			internal.DoScan(ctx, args[0], nil)

		},
	}

	imageCheck.Flags().StringVarP(&tarFile, config.ARG_TAR_TYPE, "f", "", "path of tar file")
	imageCheck.Flags().StringVarP(&outfile, config.ARG_OUTPUT, "o", config.ARG_OUTPUT, "output file location")
	imageCheck.Flags().BoolVar(&skipUpdate, config.ARG_SKIP_UPDATE, false, "skip the updating")
	imageCheck.Flags().StringVarP(&engine, config.ARG_ENGINE, "e", "docker", "contianer engine")
	imageCheck.Flags().StringVarP(&ctrNamespace, config.ARG_NAMESPACE, "n", "default", "contianerd namespace")

	containerCheck.Flags().StringVarP(&tarFile, config.ARG_TAR_TYPE, "f", "", "path of tar file")
	containerCheck.Flags().StringVarP(&outfile, config.ARG_OUTPUT, "o", "output", "output file location")
	containerCheck.Flags().BoolVar(&skipUpdate, config.ARG_SKIP_UPDATE, false, "skip the updating")
	containerCheck.Flags().StringVarP(&engine, config.ARG_ENGINE, "e", "docker", "contianer engine")
	containerCheck.Flags().StringVarP(&ctrNamespace, config.ARG_NAMESPACE, "n", "default", "contianerd namespace")

	fileSystemCheck.Flags().BoolVar(&skipUpdate, config.ARG_SKIP_UPDATE, false, "skip the updating")
	fileSystemCheck.Flags().StringVarP(&outfile, config.ARG_OUTPUT, "o", config.ARG_OUTPUT, "output file location")

	scanCmd.AddCommand(imageCheck)
	scanCmd.AddCommand(containerCheck)
	scanCmd.AddCommand(fileSystemCheck)

	rootCmd.AddCommand(scanCmd)
}
