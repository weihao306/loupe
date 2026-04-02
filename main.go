package main

import (
	"log"
	"loupe/cmd"
	"os"
)

func main() {
	if err := cmd.Execute(); err != nil {
		log.Printf("error: %v", err)
		os.Exit(1)
	}
}
