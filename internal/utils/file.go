package utils

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func SafeUntar(src string, dst string) error {
	// 打开 tar 文件
	file, err := os.Open(src)
	if err != nil {
		return err
	}
	defer file.Close()

	tarReader := tar.NewReader(file)

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		// 1. 安全检查：构建目标完整路径
		targetPath := filepath.Join(dst, header.Name)

		// 2. 防止路径遍历攻击
		// 检查计算出的路径是否仍在目标目录内
		// 使用 filepath.Rel 计算相对路径，如果相对路径以 ".." 开头，说明跳出了目录
		relPath, err := filepath.Rel(dst, targetPath)
		if err != nil || strings.HasPrefix(relPath, "..") {
			return fmt.Errorf("非法路径 (路径遍历攻击风险): %s", header.Name)
		}

		// 3. 根据文件类型处理
		switch header.Typeflag {
		case tar.TypeDir:
			// 创建目录
			if err := os.MkdirAll(targetPath, os.FileMode(header.Mode)); err != nil {
				return err
			}

		case tar.TypeReg:
			// 创建文件
			// 确保父目录存在
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return err
			}

			// 创建文件，显式设置权限
			outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(header.Mode))
			if err != nil {
				return err
			}

			// 拷贝数据，限制单文件大小防止解压炸弹（可选，此处省略具体限制逻辑）
			if _, err := io.Copy(outFile, tarReader); err != nil {
				outFile.Close()
				return err
			}
			outFile.Close()

		case tar.TypeSymlink:
			// 4. 安全处理符号链接
			// 检查链接目标是否指向解压目录外部
			linkTarget := filepath.Join(filepath.Dir(targetPath), header.Linkname)
			relLink, err := filepath.Rel(dst, linkTarget)
			if err != nil || strings.HasPrefix(relLink, "..") {
				return fmt.Errorf("非法符号链接 (指向外部目录): %s -> %s", header.Name, header.Linkname)
			}

			// 如果安全，则创建链接
			if err := os.Symlink(header.Linkname, targetPath); err != nil {
				return err
			}

		default:
			// 忽略其他类型（如设备文件、FIFO等，普通用户通常不需要这些）
			fmt.Printf("忽略非常规文件类型: %s (%v)\n", header.Name, header.Typeflag)
		}
	}
	return nil
}
