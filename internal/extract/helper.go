package extract

import "io"

// FSHelper 提供针对常用系统文件的高层访问封装，便于 analyzer 使用。
type FSHelper struct {
	FS FSView
}

func NewFSHelper(fs FSView) *FSHelper {
	return &FSHelper{FS: fs}
}

// ReadOSRelease 读取 /etc/os-release。
func (h *FSHelper) ReadOSRelease() (io.ReadCloser, error) {
	return h.FS.Open("/etc/os-release")
}

// ReadAlpineRelease 读取 /etc/alpine-release。
func (h *FSHelper) ReadAlpineRelease() (io.ReadCloser, error) {
	return h.FS.Open("/etc/alpine-release")
}

// ReadAPKInstalledDB 读取 apk 包数据库 /lib/apk/db/installed。
func (h *FSHelper) ReadAPKInstalledDB() (io.ReadCloser, error) {
	return h.FS.Open("/lib/apk/db/installed")
}
