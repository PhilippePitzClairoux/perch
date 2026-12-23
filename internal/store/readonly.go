package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"sort"

	_ "github.com/mattn/go-sqlite3"
)

// IsLogDir reports whether dir holds a Log's live database.
func IsLogDir(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, logFileName))
	return err == nil
}

// ScanLogDir walks every record of a Log directory read-only, without opening
// it for writing, so it is safe to run against a log a live monitor is
// appending to. It reads the live database and then the archive
// mini-databases, oldest-first by default. It never creates or modifies a file,
// which is what the offline `report`/`suggest` readers need.
func ScanLogDir(dir string, newestFirst bool, fn func(rec []byte) bool) error {
	return ScanLogDirKind(dir, "", newestFirst, fn)
}

// ScanLogDirKind is ScanLogDir for the records of one kind ("" for all).
func ScanLogDirKind(dir, kind string, newestFirst bool, fn func(rec []byte) bool) error {
	live := filepath.Join(dir, logFileName)
	archives, _ := filepath.Glob(filepath.Join(dir, archiveDir, "seg-*"+archiveExt))
	sort.Strings(archives)

	order := "ASC"
	scan := func(db *sql.DB) bool {
		cont, _ := scanDB(db, kind, order, fn)
		return cont
	}
	if newestFirst {
		order = "DESC"
		sort.Sort(sort.Reverse(sort.StringSlice(archives)))
		if db, err := sql.Open("sqlite3", roDSN(live)); err == nil {
			cont := scan(db)
			db.Close()
			if !cont {
				return nil
			}
		}
		for _, a := range archives {
			adb, cleanup, err := openArchive(a)
			if err != nil {
				continue
			}
			cont := scan(adb)
			cleanup()
			if !cont {
				return nil
			}
		}
		return nil
	}
	// oldest-first: archives then the live database
	for _, a := range archives {
		adb, cleanup, err := openArchive(a)
		if err != nil {
			continue
		}
		cont := scan(adb)
		cleanup()
		if !cont {
			return nil
		}
	}
	if db, err := sql.Open("sqlite3", roDSN(live)); err == nil {
		scan(db)
		db.Close()
	}
	return nil
}

// ResolveLogDir maps a user-supplied path to the directory that holds a Log's
// database: the path itself when it is a log directory, else its "events"
// sub-directory (the timeline's log name) when that is one.
func ResolveLogDir(path string) (string, bool) {
	if IsLogDir(path) {
		return path, true
	}
	if sub := filepath.Join(path, "events"); IsLogDir(sub) {
		return sub, true
	}
	return path, false
}
