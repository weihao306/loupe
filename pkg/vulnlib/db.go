package vulnlib

import (
	"database/sql"
	"log"
	"loupe/config"
	"loupe/tools"
	"os"
	"path/filepath"
	"runtime"
)

func (cli *Client) Init() (err error) {
	var homedir string
	if os.Getenv(config.ENV_VULN_DIR) != "" {
		homedir, _ = tools.ToAbsolutePath(os.Getenv(config.ENV_VULN_DIR))
	} else {
		dir, err := tools.GetHomeDir()
		if err != nil {
			log.Printf("failed to get home dir, error: %v", err)
			return err
		}

		if runtime.GOOS == "windows" {
			homedir = filepath.Join(dir, "loupedata")
		} else {
			homedir = filepath.Join(dir, ".loupe")
		}
	}

	if !tools.FileExist(homedir) {
		err = tools.MkFolder(homedir)
		if err != nil {
			log.Printf("failed to create folder, error: %v", err)
			return err
		}
	}

	dbPath := filepath.Join(homedir, "loupe.db")
	var db *sql.DB
	if !tools.FileExist(dbPath) {
		file, err := os.Create(dbPath)
		if err != nil {
			return err
		}
		file.Close()
		db, _ = sql.Open("sqlite3", dbPath)
		vulTable := `CREATE TABLE vulns (
			"ID" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
			"Hash" TEXT UNIQUE,
			"VulnName" TEXT,
			"MaxVersion" TEXT,
			"MinVersion" TEXT,
			"Description" TEXT,
			"Level" TEXT,
			"CVEID" TEXT,
			"PublishDate" TEXT,
			"Component" TEXT,
			"Score" REAL,
			"Source" TEXT);`
		query, err := db.Prepare(vulTable)
		if err != nil {
			return err
		}
		query.Exec()
	} else {
		db, _ = sql.Open("sqlite3", dbPath)
	}

	cli.DB = db
	return err
}

func (cli *Client) QueryVulnByName(name string) ([]*DBRow, error) {

	dbRows := []*DBRow{}

	sqlRow := `SELECT * FROM vulns WHERE vulnname = ?`
	rows, err := cli.DB.Query(sqlRow, name)

	if err != nil {
		return dbRows, err
	}

	defer rows.Close()

	for rows.Next() {
		r := &DBRow{}
		err = rows.Scan(&r.Id, &r.Hash, &r.VulnName,
			&r.MaxVersion, &r.MinVersion, &r.Description,
			&r.Level, &r.CVEID, &r.PublishDate,
			&r.Component, &r.Score, &r.Source)

		if err != nil || r.MaxVersion == "*" || r.MaxVersion == "-" {
			continue
		}

		dbRows = append(dbRows, r)
	}

	if err = rows.Err(); err != nil {
		return dbRows, err
	}

	return dbRows, nil
}

func (cli *Client) QueryVulnByCVEID(cveid string) ([]*DBRow, error) {

	dbRows := []*DBRow{}

	sqlRow := `SELECT * FROM vulns WHERE cveid = ?`
	rows, err := cli.DB.Query(sqlRow, cveid)

	if err != nil {
		return dbRows, err
	}

	defer rows.Close()

	for rows.Next() {
		r := &DBRow{}
		err = rows.Scan(&r.Id, &r.Hash, &r.VulnName,
			&r.MaxVersion, &r.MinVersion, &r.Description,
			&r.Level, &r.CVEID, &r.PublishDate,
			&r.Component, &r.Score, &r.Source)

		if err != nil || r.MaxVersion == "*" || r.MaxVersion == "-" {
			continue
		}

		dbRows = append(dbRows, r)
	}

	if err = rows.Err(); err != nil {
		return dbRows, err
	}

	return dbRows, nil
}
