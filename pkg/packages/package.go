package packages

import (
	"context"
	"log"
	"loupe/config"
	"loupe/pkg/distribution"
	"loupe/pkg/layer"
	"slices"
	"strings"
)

type Packages struct {
	Mani      layer.Manifest         `json:"manifest"`
	OsRelease distribution.OsVersion `json:"os_release"`

	// List all installed packages
	Packs       []*Package `json:"packs"`
	PythonPacks []*Python  `json:"python_pack"`
	NodePacks   []*Node    `json:"node_packs"`
	GOPacks     []*GOBIN   `json:"go_packs"`
	JavaPacks   []*JAVA    `json:"java_packs"`
	PHPPacks    []*PHP     `json:"php_packs"`
	RustPacks   []*Rust    `json:"rust_packs"`

	Others []*Other `json:"others"`
}

type Package struct {
	PID          string `json:"pid"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}

type Other struct {
	Name  string  `json:"name"`
	Title string  `json:"title"`
	Score float64 `json:"score"`
	Level string  `json:"level"`
	Desc  string  `json:"description"`
}

func (s *Packages) GetAppPack(ctx context.Context) error {
	m := s.Mani
	s.Packs = []*Package{}

	if slices.Contains(config.RPM_OSID, strings.ToLower(s.OsRelease.OID)) {
		err := s.getRpmPacks(ctx)
		if err != nil {
			log.Printf("Get rpm packages failed: %v", err)
		}
	}
	rd, err := m.File("var/lib/dpkg/status")
	if err != nil {
		log.Printf("Dpkg get failed, error: %v", err)
	}
	dpkg := rd.String()
	if dpkg != "" {
		err = s.getAptPacks(ctx, dpkg)
		log.Printf("Apt package get failed, error: %v", err)
	}
	rd, err = m.File("lib/apk/db/installed")
	if err != nil {
		log.Printf("Apk get failed, error: %v", err)
	}
	apk := rd.String()
	if apk != "" {
		err = s.getAlpinePacks(ctx, apk)
		log.Printf("Alpine package get failed, error: %v", err)
	}

	rd, err = m.File("var/log/pacman.log")
	if err != nil {
		log.Printf("Pacman get failed, error: %v", err)
	}
	pacman := rd.String()
	if pacman != "" {
		err = s.getPacmanPacks(ctx, pacman)
		log.Printf("Arch package get failed, error: %v", err)
	}

	err = s.getPythonPacks(ctx)
	log.Printf("Python package get failed, error: %v", err)
	err = s.Traverse(ctx)
	log.Printf("Traverse package get failed, error: %v", err)

	return err
}
