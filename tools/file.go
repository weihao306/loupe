package tools

import "os"

// FileExist 检查指定路径的文件是否存在。
// 如果文件存在，则返回 true，否则返回 false。
func FileExist(path string) bool {
	_, err := os.Stat(path)
	if err != nil {
		return os.IsExist(err)
	}
	return true
}
