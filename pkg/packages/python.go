package packages

import (
	"context"
	"loupe/tools"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

type Python struct {
	Version   string `json:"version"`
	SitePacks []*PIP `json:"SitePacks"`
	SitePath  string `json:"sitePath"`
}

type PIP struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var (
	pyVersion = regexp.MustCompile(`^python\d+\.\d+$`)
	module    = regexp.MustCompile(`(.*).dist-info`)
)

// GetSitePacks get pip installed module. find all installed packs in
// /usr/local/lib/<python-version>/site-packages. list all the `.dist-info`
// directories and parse it. ignore `.egg-info` directories. same as
// `pip freeze`
func (s *Packages) getSitePacks(ctx context.Context) error {
	m := s.Mani
	fsys := filepath.Join(m.Localpath, "usr/local/lib")
	dir, err := os.ReadDir(fsys)
	if err != nil {
		return err
	}
	for _, f := range dir {
		if ok := pyVersion.MatchString(f.Name()); ok {
			path := filepath.Join(fsys, f.Name(), "site-packages")
			if ok := tools.FileExist(path); !ok {
				path = filepath.Join(fsys, f.Name(), "dist-packages")
				if ok := tools.FileExist(path); !ok {
					continue
				}
			}
			sitePack, err := getPIPModules(path)
			if err != nil {
				return err
			}
			py := &Python{
				Version:   f.Name(),
				SitePacks: sitePack,
				SitePath:  strings.TrimPrefix(path, m.Localpath),
			}
			s.PythonPacks = append(s.PythonPacks, py)
		}
	}
	return nil
}

// getPIPModules get all install module from site-packages
func getPIPModules(path string) ([]*PIP, error) {
	pips := []*PIP{}
	dir, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	for _, f := range dir {
		find := module.FindString(f.Name())
		if find != "" {
			p := parse(f.Name())
			pips = append(pips, p)
		}
	}
	return pips, nil
}

// getPyproject from pyproject.toml
func getPyproject(filename string) (*Python, error) {
	py := &Python{}
	pips := []*PIP{}

	data, err := os.ReadFile(filename)
	if err != nil {
		return py, err
	}

	var config map[string]interface{}

	_, err = toml.Decode(string(data), &config)
	if err != nil {
		return py, err
	}

	libs := config["tool"].(map[string]interface{})["poetry"].(map[string]interface{})["dependencies"].(map[string]interface{})
	for name, version := range libs {
		if name == "python" {
			py.Version = strings.TrimPrefix(version.(string), "^")
			continue
		}

		pip := &PIP{
			Name:    name,
			Version: strings.TrimPrefix(version.(string), "^"),
		}

		pips = append(pips, pip)
	}

	py.SitePacks = pips
	py.SitePath = "poetry"

	return py, nil
}

// getLocalPythonPacks for command `pip install packs -t <path>`
func getLocalPythonPacks(path string) ([]*PIP, error) {
	pips := []*PIP{}

	dir, err := os.ReadDir(path)
	if err != nil {
		return pips, err
	}

	for _, f := range dir {
		find := module.FindString(f.Name())
		if find != "" {
			p := parse(f.Name())
			pips = append(pips, p)
		}

	}

	return pips, nil
}

func parse(pathname string) *PIP {
	moduleVersion := strings.Replace(pathname, ".dist-info", "", -1)
	v := strings.Split(moduleVersion, "-")
	p := &PIP{
		Name:    v[0],
		Version: v[1],
	}
	return p
}
