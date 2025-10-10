package packages

import (
	"fmt"
	"io"
	"loupe/tools"
	"os"
	"path/filepath"
	"strings"

	"github.com/tidwall/gjson"
)

type NPM struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Node struct {
	Version string `json:"version"`
	NPMS    []*NPM `json:"NPMS"`
}

var (
	npms = []string{"pug", "axios", "typescript", "mongodb", "lodash", "Mongoose", "redux", "osenv",
		"jest", "qs", "rxjs", "fs-extra", "ua-parser-js", "koa", "express", "d3", "express", "http-proxy",
		"Fastify", "socket.io", "dotenv", "async", "mssql", "cross-env", "redis", "nedb", "fusion", "asynckit",
		"run-async", "core-js"}
)

func NpmMatch(pack string) Suspicion {
	t := Suspicion{
		Types: Unknown,
	}

	// filter the origin packages
	for _, npm := range npms {
		if pack == strings.ToLower(npm) {
			return t
		}
	}

	if p := confusionCheck(pack, npms); p != "" {
		t.Types = Confusion
		t.OriginPack = p
	}

	return t
}

func (s *Packages) getNodeModulePacks(nodePath string) error {

	m := s.Mani

	sys := filepath.Join(m.Localpath, nodePath)
	dir, err := os.ReadDir(sys)
	if err != nil {
		return err
	}

	npms, _ := getNodeModules(sys, dir)

	node := &Node{
		Version: fmt.Sprintf(`nodejs (%s)`, strings.TrimSuffix(nodePath, "node_modules")),
		NPMS:    npms,
	}

	if strings.Contains(nodePath, "usr/local/lib/node_modules") {
		node.Version = "nodejs (global)"
	}

	s.NodePacks = append(s.NodePacks, node)

	return nil
}

func getNodeModules(path string, dir []os.DirEntry) ([]*NPM, error) {
	npms := []*NPM{}

	for _, f := range dir {
		if f.IsDir() {
			jsonFile := filepath.Join(path, f.Name(), "package.json")
			if ok := tools.FileExist(jsonFile); !ok {
				continue
			}

			moduleFile, err := os.Open(jsonFile)
			if err != nil {
				continue
			}

			data, _ := io.ReadAll(moduleFile)
			version := gjson.Get(string(data), "version")

			npm := &NPM{
				Version: version.String(),
				Name:    f.Name(),
			}

			npms = append(npms, npm)
			moduleFile.Close()
		}

	}

	return npms, nil
}
