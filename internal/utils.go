package internal

import (
	"context"
	"io"
	"log"
	"loupe/config"
	"loupe/pkg/vulnlib"
	"sync"
)

func DoScan(ctx context.Context, tarFile string, tarIO []io.ReadCloser) {
	var wg sync.WaitGroup

	// Get vulnerability database
	if !ctx.Value("skip").(bool) {
		err := vulnlib.Fetch(ctx)
		if err != nil {
			log.Printf("failed to get vulnerability database")
		}
	}

	if ctx.Value(config.ARG_TAR_TYPE).(string) == "filesystem" {
		log.Printf(config.Green("Begin to analyze the layer"))
	}
}
