// Package sqlitedb opens Flapmon's SQLite files the same way everywhere:
// WAL mode, so the CLI can read and write beside the daemon, one connection,
// and numbered migrations recorded in PRAGMA user_version.
package sqlitedb

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite" // pure-Go SQLite, keeps CGO_ENABLED=0 builds
)

// Open opens the database at file. Unless readOnly, it creates the file and
// brings its schema up to date; read-only, a missing file is an error.
func Open(file string, readOnly bool, migrations []string) (*sql.DB, error) {
	if !readOnly {
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			return nil, err
		}
		// SQLite gives the -wal and -shm files the database's mode, so it has
		// to be right before they're made.
		f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o640)
		if err != nil {
			return nil, err
		}
		f.Close()
	} else if _, err := os.Stat(file); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(10000)")
	q.Add("_pragma", "foreign_keys(1)")
	if readOnly {
		q.Add("mode", "ro")
	} else {
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "synchronous(NORMAL)")
		q.Add("_txlock", "immediate")
	}
	dsn := "file:" + (&url.URL{Path: file}).EscapedPath() + "?" + q.Encode()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", file, err)
	}
	if !readOnly {
		if err := migrate(db, migrations); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate %s: %w", file, err)
		}
		os.Chmod(file, 0o640)
	}
	return db, nil
}

func migrate(db *sql.DB, migrations []string) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this flapmon (%d)", v, len(migrations))
	}
	for i := v; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
