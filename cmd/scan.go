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
  $ loupe scan docker image nginx:latest

  # Scan a containerd container image
  $ loupe scan containerd image nginx:latest

  # Scan a container image with specific host
  $ DOCKER_HOST=<DOCKER host> loupe scan docker image nginx:latest

  # Scan a container image from a tar archive
  $ loupe scan image -f python.tar
 
  # Scan a running container
  $ loupe scan container nginx1

  # Scan a exported container from a tar archive
  $ loupe scan container -f nginx.tar

  # Scan a filesystem
  $ loupe scan fs filepath/`}

	imageCheck := &cobra.Command{
		Use:   "image",
		Short: "input from image",
		Run: func(cmd *cobra.Command, args []string) {

			ctx := config.Ctx
			ctx = context.WithValue(ctx, CTX_TAR_TYPE, "image")
			ctx = context.WithValue(ctx, CTX_OUTPUT, outfile)
			ctx = context.WithValue(ctx, CTX_SKIP_UPDATE, skipUpdate)
			ctx = context.WithValue(ctx, CTX_ENGINE, engine)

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
			ctx = context.WithValue(ctx, CTX_TAR_TYPE, "container")
			ctx = context.WithValue(ctx, CTX_OUTPUT, outfile)
			ctx = context.WithValue(ctx, CTX_SKIP_UPDATE, skipUpdate)
			ctx = context.WithValue(ctx, CTX_ENGINE, engine)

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
			ctx = context.WithValue(ctx, CTX_TAR_TYPE, "filesystem")
			ctx = context.WithValue(ctx, CTX_OUTPUT, outfile)
			ctx = context.WithValue(ctx, CTX_SKIP_UPDATE, skipUpdate)

			if len(args) < 1 {
				fmt.Println("Require path of filesystem.")
				os.Exit(1)
			}

			internal.DoScan(ctx, args[0], nil)

		},
	}

	imageCheck.Flags().StringVarP(&tarFile, ARG_TAR_TYPE, "f", "", "path of tar file")
	imageCheck.Flags().StringVarP(&outfile, ARG_OUTPUT, "o", ARG_OUTPUT, "output file location")
	imageCheck.Flags().BoolVar(&skipUpdate, ARG_SKIP_UPDATE, false, "skip the updating")
	imageCheck.Flags().StringVarP(&engine, ARG_ENGINE, "e", "docker", "contianer engine")

	containerCheck.Flags().StringVarP(&tarFile, ARG_TAR_TYPE, "f", "", "path of tar file")
	containerCheck.Flags().StringVarP(&outfile, ARG_OUTPUT, "o", "output", "output file location")
	containerCheck.Flags().BoolVar(&skipUpdate, ARG_SKIP_UPDATE, false, "skip the updating")
	containerCheck.Flags().StringVarP(&engine, ARG_ENGINE, "e", "docker", "contianer engine")

	fileSystemCheck.Flags().BoolVar(&skipUpdate, ARG_SKIP_UPDATE, false, "skip the updating")
	fileSystemCheck.Flags().StringVarP(&outfile, ARG_OUTPUT, "o", ARG_OUTPUT, "output file location")

	scanCmd.AddCommand(imageCheck)
	scanCmd.AddCommand(containerCheck)
	scanCmd.AddCommand(fileSystemCheck)

	rootCmd.AddCommand(scanCmd)
}
