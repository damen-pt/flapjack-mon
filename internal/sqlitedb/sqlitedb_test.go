package sqlitedb

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFilesAreNotWorldReadable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "x.db")
	db, err := Open(file, false, []string{`CREATE TABLE t (a)`})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		st, err := os.Stat(file + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o007 != 0 {
			t.Errorf("x.db%s has mode %o", suffix, st.Mode().Perm())
		}
	}
}
