package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// FileExist 检查指定文件路径是否存在。
// 如果存在，则返回 true，否则返回 false。
func FileExist(path string) bool {
	_, err := os.Stat(path)
	if err != nil {
		return os.IsExist(err)
	}
	return true
}

// 新建文件夹
func MkFolder(path string) error {
	if !FileExist(path) {
		err := os.MkdirAll(path, os.FileMode(0755))
		if err != nil {
			return err
		}
	}
	return nil
}

// 将相对路径转为绝对路径
func ToAbsolutePath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty path provided")
	}

	cleanPath := filepath.Clean(path)
	if filepath.IsAbs(cleanPath) {
		return cleanPath, nil
	}

	return filepath.Abs(cleanPath)
}

func GetHomeDir() (string, error) {
	if runtime.GOOS == "windows" {
		dir, err := os.Getwd()
		if err != nil {
			return "", nil
		}
		return dir, nil
	}

	dir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return dir, nil
}
