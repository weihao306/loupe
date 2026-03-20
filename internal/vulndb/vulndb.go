package vulndb

import (
	"gorm.io/gorm"
)

type DBConn struct {
	DBPath  string // sqlite文件路径
	Options string // 连接配置
}

type DB struct {
	orm  *gorm.DB
	conn *DBConn
}

func Open(dbPath string, options string) (*DB, error) {

	return nil, nil
}
