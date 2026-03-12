package utils

import (
	"fmt"
	"path/filepath"
	"strings"
)

// digest 形如 "sha256:xxxx..."，转为 blobs/sha256/xxxx
func DigestToBlobPath(digest string) (string, error) {
	parts := strings.SplitN(digest, ":", 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("invalid digest: %s", digest)
	}
	algo := parts[0] // sha256
	enc := parts[1]  // hex
	if algo != "sha256" {
		return "", fmt.Errorf("unsupported algorithm: %s", algo)
	}
	return filepath.Join("blobs", algo, enc), nil
}
