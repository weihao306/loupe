package packages

import (
	"context"
	"fmt"
	"io"
	"io/fs"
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

var (
	pypis = []string{"requests", "Django", "Flask", "datadog", "numpy", "Pillow", "PyYAML", "PySocks",
		"Scrapy", "scipy", "scapy", "Twisted", "torch", "torchvision", "pandas", "pastas", "algoliasearch", "tornado",
		"pypcap", "semidbm", "signalfx", "cassandra-driver", "ShopifyAPI", "zoomeye", "osc", "PyPtt", "flake8", "opencv-python",
		"distributed", "virtualenv", "selenium", "bs4", "beautifulsoup4", "lxml", "pylint", "pywin32", "web3", "pyebpf",
		"matplotlib", "pytest", "paramiko", "PySMT", "claripy", "angr", "urllib3", "urllib"}

	maliciousPypis = map[string]string{
		"smi":          "pysmi",
		"smb":          "pysmb",
		"opencv":       "opencv-python",
		"python-mysql": "PyMySQL",
		"python-ftp":   "pyftpdlib",
		"ascii2text":   "art",
		"zlibsrc":      "zlib",
		"browserdiv":   "pybrowsers",
		"pwn":          "pwntools",
		"pymocks":      "unittest.mock",
		"PyProto2":     "unknown",
		"free-net-vpn": "unknown",
		"ebpf":         "pyebpf",
		"yaml":         "PyYAML",
	}

	pyDoubleQuoteRex = regexp.MustCompile(`"(.*?)"`)
	pySingleQuoteRex = regexp.MustCompile(`'(.*?)'`)
)

// GetPythonPacks get pip installed module. find all installed packs in
// /usr/local/lib/<python-version>/site-packages. list all the `.dist-info`
// directories and parse it. ignore `.egg-info` directories. same as
// `pip freeze`
func (s *Packages) getPythonPacks(ctx context.Context) error {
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

func ListPythonPth(sitePath string) []string {
	targetPaths := []string{}
	files, err := os.ReadDir(sitePath)
	if err != nil {
		return targetPaths
	}

	for _, file := range files {
		if file.IsDir() {
			continue
		}

		if filepath.Ext(file.Name()) == ".pth" {
			targetPaths = append(targetPaths, file.Name())
		}
	}

	return targetPaths
}

// PyMalwareScan the malicious packages from pip
// reference: https://github.com/DataDog/guarddog
func PyMalwareScan(filename string) Suspicion {
	t := Suspicion{
		Types: Unknown,
	}

	f, err := os.Open(filename)
	if err != nil {
		return t
	}

	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return t
	}

	d := []string{}

	doubleQuotesMatch := pyDoubleQuoteRex.FindAllStringSubmatch(string(data), -1)
	singleQuotesMatch := pySingleQuoteRex.FindAllStringSubmatch(string(data), -1)

	for _, q := range doubleQuotesMatch {
		d = append(d, q[1])
	}
	for _, q := range singleQuotesMatch {
		d = append(d, q[1])
	}

	if url := pyCheckLink(d); url != "" {
		t.Types = Malware
		t.OriginPack = fmt.Sprintf("suspcious url '%s' are detected.", url)

		return t
	}

	if command := pyCheckCommand(d, string(data)); command != "" {
		t.Types = Malware
		t.OriginPack = fmt.Sprintf(`malicious command "%s" are detected.`, command)

		return t
	}

	return t
}

func pyCheckLink(d []string) string {
	httpRegex := []*regexp.Regexp{
		regexp.MustCompile(`(http[s]?:\/\/bit\.ly.*)$`),
		regexp.MustCompile(`(http[s]?:\/\/.*\.(link|xyz|tk|ml|ga|cf|gq|pw|top|club|mw|bd|ke|am|sbs|date|quest|cd|bid|cd|ws|icu|cam|uno|email|stream))$`),
		regexp.MustCompile(`(http[s]?:\/\/.*\.(link|xyz|tk|ml|ga|cf|gq|pw|top|club|mw|bd|ke|am|sbs|date|quest|cd|bid|cd|ws|icu|cam|uno|email|stream)\/)`),
	}

	for _, l := range d {
		for _, reg := range httpRegex {
			httpMatch := reg.FindStringSubmatch(l)
			if len(httpMatch) > 0 {
				return httpMatch[1]
			}
		}
	}
	return ""
}

func pyCheckCommand(d []string, data string) string {
	execRegex := []*regexp.Regexp{
		regexp.MustCompile(`os.system\((.*)\)`),
		regexp.MustCompile(`exec\((.*)\)`),
		regexp.MustCompile(`os.popen\((.*)\)`),
		regexp.MustCompile(`eval\((.*)\)`),
		regexp.MustCompile(`subprocess.Popen\((.*)$,.*\)`),
		regexp.MustCompile(`os.execl\((.*)\)`),
		regexp.MustCompile(`os.execve\((.*)\)`),
		regexp.MustCompile(`os.spawnl\((.*)\)`),
		regexp.MustCompile(`globals\(\)['eval']\((.*)\)`),
	}

	for _, l := range d {
		// Plain test checking
		if strings.Contains(l, "powershell") || strings.Contains(l, "chmod +x") ||
			strings.Contains(l, "/dev/tcp/") ||
			(strings.Contains(l, "curl") || strings.Contains(l, "wget") && strings.Contains(l, "bash")) {
			return l
		}
	}

	for _, reg := range execRegex {
		regMatch := reg.FindStringSubmatch(data)
		if len(regMatch) < 2 {
			continue
		}

		if len(regMatch[1]) > 30 {
			return regMatch[0]
		}

	}
	return ""
}

func PyMatch(pack string) Suspicion {
	t := Suspicion{
		Types: Unknown,
	}
	pack = strings.ToLower(pack)

	// filter the origin packages
	for _, pypi := range pypis {
		if pack == strings.ToLower(pypi) {
			return t
		}
	}

	if p := malwareCheck(pack); p != "" {
		t.Types = Confusion
		t.OriginPack = p
		return t
	}

	if p := confusionCheck(pack, pypis); p != "" {
		t.Types = Confusion
		t.OriginPack = p
	}

	return t
}

func malwareCheck(pack string) string {
	for mal, ori := range maliciousPypis {
		if pack == mal {
			return ori
		}
	}
	return ""
}

func ListPythonSitePack(sitePath string) []string {
	targetPaths := []string{}

	fsys := os.DirFS(sitePath)

	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return nil
		}

		if filepath.Base(path) == "setup.py" || filepath.Base(path) == "__init__.py" {
			targetPaths = append(targetPaths, path)
		}
		return nil

	}); err != nil {
		return targetPaths
	}

	return targetPaths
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
