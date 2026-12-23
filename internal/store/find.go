package store

import (
	"database/sql"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// Query selects records of a Log by its columns.
type Query struct {
	Where string // SQL condition on the events table, "" for all
	Args  []any
	// Container, if set, selects by the container column (JSON). It is asked
	// once for each distinct container.
	Container func(json string) bool
	Before    int64 // only records with a lower seq, if set
	Offset    int
	Limit     int
	CountTo   int  // stop counting matches here
	Archives  bool // continue in the archives
	// Order is an SQL ordering to use instead of newest first. It covers the
	// live database only, and must not come from outside.
	Order string
}

// Found is a page of records, newest first.
type Found struct {
	Raw     [][]byte
	LastSeq int64 // of the last one in Raw
	Matched int
	More    bool // there are more matches than Matched
}

// reader returns the read-only handle, after saving what is waiting. Reads do not
// hold up Append.
func (l *Log) reader() (*sql.DB, error) {
	l.Flush() // if that fails, the older records are still worth reading
	l.roOnce.Do(func() {
		l.ro, l.roErr = sql.Open("sqlite3", roDSN(filepath.Join(l.dir, logFileName)))
		if l.roErr == nil {
			l.ro.SetMaxOpenConns(4)
			l.ro.SetConnMaxIdleTime(time.Minute) // each has a page cache
		}
	})
	return l.ro, l.roErr
}

// console returns a read-only handle for the SQL console. Its connections clamp
// SQLITE_LIMIT_LENGTH so no single value can exhaust memory; it is kept apart
// from reader() so internal reads are unaffected.
func (l *Log) console() (*sql.DB, error) {
	l.conOnce.Do(func() {
		registerConsoleDriver()
		l.con, l.conErr = sql.Open(consoleDriverName, roDSN(filepath.Join(l.dir, logFileName)))
		if l.conErr == nil {
			l.con.SetMaxOpenConns(2)
			l.con.SetConnMaxIdleTime(time.Minute)
		}
	})
	return l.con, l.conErr
}

// Rows runs a query on the live database and calls scan for every row.
func (l *Log) Rows(scan func(*sql.Rows) error, query string, args ...any) error {
	if l == nil {
		return nil
	}
	db, err := l.reader()
	if err != nil {
		return err
	}
	return eachRow(db, scan, query, args...)
}

func eachRow(db *sql.DB, scan func(*sql.Rows) error, query string, args ...any) error {
	rows, err := db.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Find returns the records selected by q.
func (l *Log) Find(q Query) (Found, error) {
	var f Found
	if l == nil {
		return f, nil
	}
	q.CountTo = max(q.CountTo, q.Offset+q.Limit)
	db, err := l.reader()
	if err != nil {
		return f, err
	}
	if err := find(db, q, &f); err != nil || !q.Archives || q.Order != "" {
		return f, err
	}
	l.mu.Lock()
	archives := l.archiveFiles()
	l.mu.Unlock()
	sort.Sort(sort.Reverse(sort.StringSlice(archives)))
	for _, a := range archives {
		if f.More {
			break
		}
		adb, cleanup, err := openArchive(a)
		if err != nil {
			continue // a damaged archive should not hide the others
		}
		find(adb, q, &f)
		cleanup()
	}
	return f, nil
}

// find adds the matches in one database to f.
func find(db *sql.DB, q Query, f *Found) error {
	var conds []string
	args := slices.Clone(q.Args)
	if q.Where != "" {
		conds = append(conds, "("+q.Where+")")
	}
	if q.Container != nil {
		col := "container"
		if !hasColumn(db, "container") { // an archive of an older perch
			col = containerOfRaw
		}
		var in []string
		err := eachRow(db, func(r *sql.Rows) error {
			var c string
			err := r.Scan(&c)
			if err == nil && q.Container(c) {
				in = append(in, "?")
				args = append(args, c)
			}
			return err
		}, `SELECT DISTINCT `+col+` FROM events WHERE `+col+` <> '' UNION ALL SELECT ''`)
		if err != nil {
			return err
		}
		conds = append(conds, col+" IN ("+strings.Join(in, ",")+")")
	}
	if q.Before > 0 {
		conds = append(conds, "seq < ?")
		args = append(args, q.Before)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	order := "seq DESC"
	if q.Order != "" {
		order = q.Order + ", seq DESC"
	}
	// One walk both counts and finds the page, as it may have to read
	// everything.
	var page []int64
	n := f.Matched
	err := eachRow(db, func(r *sql.Rows) error {
		var seq int64
		if err := r.Scan(&seq); err != nil {
			return err
		}
		if n == q.CountTo {
			f.More = true
			return nil
		}
		if n >= q.Offset && n < q.Offset+q.Limit {
			page = append(page, seq)
		}
		n++
		return nil
	}, `SELECT seq FROM events`+where+` ORDER BY `+order+` LIMIT ?`, append(args, q.CountTo-n+1)...)
	if err != nil {
		return err
	}
	f.Matched = n
	for _, seq := range page {
		var raw []byte
		if db.QueryRow(`SELECT raw FROM events WHERE seq = ?`, seq).Scan(&raw) == nil { // else rotated away
			f.Raw = append(f.Raw, raw)
			f.LastSeq = seq
		}
	}
	return nil
}

const containerOfRaw = `coalesce(json_extract(CAST(raw AS TEXT), '$.container'), '')`

func hasColumn(db *sql.DB, name string) bool {
	var n int
	db.QueryRow(`SELECT count(*) FROM pragma_table_info('events') WHERE name = ?`, name).Scan(&n)
	return n > 0
}

// Archives returns the number of archive files.
func (l *Log) Archives() int {
	if l == nil {
		return 0
	}
	return len(l.archiveFiles())
}
