package distribution

import (
	"context"
	"log"
	"loupe/pkg/layer"
	"regexp"
	"strings"
)

var paths = []string{"etc/os-release", "etc/centos-release"}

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
		case "etc/os-release":
			index := strings.Index(line, "=")
			if index > -1 {
				values := strings.Split(line, "=")
				values[1] = strings.ReplaceAll(values[1], `"`, "")
				m[values[0]] = values[1]
			}
		case "etc/centos-release":
			m["NAME"] = "CentOS Linux"
			m["OID"] = "rhel"
			m["VERSION_ID"] = versionRegex.FindString(line)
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
	detectRpmOS(kv, os)
	return os, nil
}

// 对rpm系列的os进行筛选
func detectRpmOS(os_release map[string]string, os_version *OsVersion) error {
	rpmId := []string{"centos", "rhel", "suse", "fedora"}

	if _, exists := os_release["ID_LIKE"]; exists {
		id_likes := strings.Split(os_release["ID_LIKE"], " ")
		for _, r := range rpmId {
			if strings.ToLower(os_release["ID"]) == r {
				os_version.OID = os_release["ID"]
				return nil
			}
			for _, id := range id_likes {
				if strings.ToLower(id) == r {
					os_version.OID = id
					return nil
				}
			}
		}
	}
	return nil
}
