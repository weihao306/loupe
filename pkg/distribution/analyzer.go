package distribution

import (
	"context"
	"log"
	"loupe/pkg/layer"
	"regexp"
	"strings"
)

var paths = []string{"etc/os-release", "etc/centos-release", "etc/photon-release", "usr/lib/os-release"}

// DetectOs get os version
func DetectOs(ctx context.Context, m layer.Manifest) (*OsVersion, error) {
	osv := &OsVersion{
		NAME: "Linux",
		OID:  "linux",
	}

	for _, n := range paths {
		rd, err := m.File(n)
		if err != nil {
			log.Printf("detect os error: %v", err)
			continue
		}
		config := rd.String()
		if config != "" {
			osv, err = getOs(config, n)
			if err != nil {
				log.Printf("parse os error: %v", err)
			}
			break
		}
	}
	return osv, nil

}

func parse(config, path string) (map[string]string, error) {
	lines := strings.Split(config, "\n")
	m := make(map[string]string)
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		versionRegex := regexp.MustCompile(`(\d+\.)?(\d+\.)?(\*|\d+)$`)
		switch path {
		case "etc/os-release", "usr/lib/os-release":
			index := strings.Index(line, "=")
			if index > -1 {
				values := strings.Split(line, "=")
				values[1] = strings.Replace(values[1], `"`, "", -1)
				m[values[0]] = values[1]
			}
		case "etc/centos-release":
			m["NAME"] = "CentOS Linux"
			m["OID"] = "CentOS"
			m["VERSION_ID"] = versionRegex.FindString(line)

		case "etc/photon-release":
			index := strings.Index(line, "=")
			if index > -1 {
				values := strings.Split(line, "=")
				m["VERSION"] = values[1]
			} else {
				m["NAME"] = "VMware Photon OS"
				m["OID"] = "Photon"
				m["VERSION_ID"] = versionRegex.FindString(line)
			}
		default:
			// ignore
		}
	}
	return m, nil
}

func getOs(config, path string) (*OsVersion, error) {
	kv, err := parse(config, path)
	if err != nil {
		return nil, err
	}
	os := &OsVersion{
		NAME: "Linux",
		OID:  "linux",
	}
	for k, v := range kv {
		switch k {
		case "NAME":
			os.NAME = v
		case "OID", "ID":
			os.OID = v
		case "VERSION":
			os.VERSION = v
		case "VERSION_ID":
			os.VERSION_ID = v
		}
	}
	return os, nil
}
