package store

import (
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"
)

// Console query limits. The SQL console runs arbitrary read-only SELECTs, so a
// single query must never be able to exhaust the monitor's memory: a function
// like hex(randomblob(2e8)) materialises hundreds of megabytes per value, and a
// wide row or many rows multiply that. maxConsoleValue caps any one value at the
// SQLite level (a bigger value errors instead of allocating); maxConsoleResult
// caps the cumulative bytes QuerySQL buffers across all cells. These bound peak
// memory regardless of the query; the row/time caps alone do not (one wide row
// is one row, and allocation outruns the deadline).
const (
	maxConsoleValue  = 16 << 20  // per value (SQLITE_LIMIT_LENGTH)
	maxConsoleResult = 128 << 20 // total buffered per query
)

// consoleDriver registers (once) a read-only SQLite driver whose connections
// clamp SQLITE_LIMIT_LENGTH, so the console cannot build an enormous value.
const consoleDriverName = "sqlite3_console"

var consoleDriverOnce sync.Once

func registerConsoleDriver() {
	consoleDriverOnce.Do(func() {
		sql.Register(consoleDriverName, &sqlite3.SQLiteDriver{
			ConnectHook: func(c *sqlite3.SQLiteConn) error {
				c.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, maxConsoleValue)
				return nil
			},
		})
	})
}

// A Log is a durable, SQLite-backed record stream. Records are rows in a single
// live database file (log.db); retention evicts the oldest rows into sealed,
// gzip-compressed "mini-database" archive files under archive/, replicating the
// segmented-gzip-plus-archive lifecycle the gzip log used to provide, while
// keeping the live data in one file the SQL console can query directly.
//
// The live database carries typed columns (so the console can query by kind,
// severity, pid, time, …) alongside the original record bytes (raw), which Scan
// yields unchanged so existing JSON readers keep working.

const (
	logFileName = "log.db"
	archiveDir  = "archive"
	archiveExt  = ".db.gz"

	evictEvery    = 2000             // run retention at most once per this many appends
	evictInterval = 30 * time.Second // …or at least this often
)

// Event is one record to append. Seq is assigned by the caller and is the
// primary key. Raw is the opaque record payload Scan yields back verbatim.
type Event struct {
	Seq      uint64
	Time     time.Time
	Kind     string
	Type     string
	Severity string
	PID      uint32
	PPID     uint32
	UID      uint32
	Comm     string
	Summary  string
	MITRE    string // space-joined technique IDs
	Excluded bool
	// Container is where it happened, as JSON; "" on the host.
	Container string
	Raw       []byte
	// Now saves the record, and those before it, without waiting for BatchDelay.
	Now bool
}

// LogConfig tunes retention and archiving.
type LogConfig struct {
	// SegmentBytes is advisory: the live database is kept under MaxTotalBytes,
	// and when size-based eviction runs it archives in chunks around this size.
	// Default 16 MiB.
	SegmentBytes int64
	// SegmentAge is accepted for compatibility; retention is driven by MaxAge.
	SegmentAge time.Duration
	// MaxSegments keeps at most this many archive files (0 = unlimited).
	MaxSegments int
	// MaxTotalBytes caps the live database file; older rows are evicted
	// (archived, then deleted) to stay under it. 0 = off. Default 512 MiB.
	MaxTotalBytes int64
	// MaxAge evicts rows older than this from the live database. 0 = off.
	MaxAge time.Duration
	// Archive folds evicted rows into a gzip-compressed mini-database under
	// archive/ instead of deleting them outright.
	Archive bool
	// BatchDelay is how long a record may wait to be saved together with others,
	// which takes far fewer writes. The ones waiting are lost if the process is
	// killed. 0 saves each at once.
	BatchDelay time.Duration
}

// LogStats summarises the live database and its archives.
type LogStats struct {
	Segments    int       `json:"segments"`     // archive mini-databases
	Records     int64     `json:"records"`      // live rows (+ archived, tracked in meta)
	ActiveBytes int64     `json:"active_bytes"` // live database file size
	SealedBytes int64     `json:"sealed_bytes"` // total size of archive files
	Oldest      time.Time `json:"oldest,omitempty"`
	Newest      time.Time `json:"newest,omitempty"`
}

// Col is a column declaration for ReplaceTable (inventory snapshots).
type Col struct {
	Name string
	Type string // TEXT | INTEGER | REAL
}

// Log is a SQLite-backed record stream. It is safe for concurrent use.
type Log struct {
	dir string
	cfg LogConfig

	mu  sync.Mutex
	db  *sql.DB
	ins *sql.Stmt

	roOnce sync.Once
	ro     *sql.DB // lazily-opened read-only handle for internal reads
	roErr  error

	conOnce sync.Once
	con     *sql.DB // lazily-opened read-only handle for the SQL console (value-size clamped)
	conErr  error

	pending []Event   // not saved yet, see batch.go
	waiting bool      // a timer will save them
	retryAt time.Time // no more tries before this, after a failure
	failed  error     // from the timer, for the next Append to return

	sinceEvict int
	lastEvict  time.Time
	counts     map[Group]int64 // of the live rows
	archived   int64           // rows moved to archives (for Records total)

	autoSeq  uint64 // next seq for callers that pass Seq==0 (e.g. attest)
	autoInit bool
}

// writeDSN opens the live database for writing, in WAL mode with incremental
// auto-vacuum so deletes reclaim space.
func writeDSN(path string) string {
	return "file:" + path + "?_busy_timeout=5000&_journal_mode=WAL&_synchronous=NORMAL&_auto_vacuum=incremental"
}

// roDSN opens the live database read-only (for the console). It sets no
// write-requiring pragmas — doing so on a read-only handle errors.
func roDSN(path string) string {
	return "file:" + path + "?mode=ro&_query_only=true&_busy_timeout=5000"
}

// archiveDSN opens a static archive mini-database read-only and immutable (no
// locking or journal files, since the file never changes).
func archiveDSN(path string) string {
	return "file:" + path + "?mode=ro&immutable=1&_busy_timeout=5000"
}

func openLog(dir string, cfg LogConfig) (*Log, error) {
	if cfg.SegmentBytes <= 0 {
		cfg.SegmentBytes = 16 << 20
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = 512 << 20
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", writeDSN(filepath.Join(dir, logFileName)))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // single writer; WAL still allows concurrent readers
	if err := initSchema(db); err != nil {
		db.Close()
		return nil, err
	}
	ins, err := db.Prepare(`INSERT OR REPLACE INTO events
		(seq, ts, kind, type, severity, pid, ppid, uid, comm, summary, mitre, excluded, raw, container)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		db.Close()
		return nil, err
	}
	l := &Log{dir: dir, cfg: cfg, db: db, ins: ins, lastEvict: time.Now()}
	if v, ok := l.metaIntVal("archived_records"); ok {
		l.archived = v
	}
	if err := l.loadCounts(); err != nil {
		db.Close()
		return nil, err
	}
	return l, nil
}

func initSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS events(
			seq INTEGER PRIMARY KEY,
			ts INTEGER NOT NULL,
			kind TEXT, type TEXT, severity TEXT,
			pid INTEGER, ppid INTEGER, uid INTEGER,
			comm TEXT, summary TEXT, mitre TEXT,
			excluded INTEGER, raw BLOB)`,
		// Covers the counts and charts, which are taken over all records.
		`CREATE INDEX IF NOT EXISTS idx_events_time ON events(ts, kind, type, severity)`,
		`DROP INDEX IF EXISTS idx_events_ts`,
		`CREATE INDEX IF NOT EXISTS idx_events_type ON events(type)`,
		`CREATE INDEX IF NOT EXISTS idx_events_pid ON events(pid)`,
		`CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind)`,
		`CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity)`,
		`CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return err
		}
	}
	if !hasColumn(db, "container") { // made by an older perch
		for _, s := range []string{
			`ALTER TABLE events ADD COLUMN container TEXT NOT NULL DEFAULT ''`,
			`UPDATE events SET container = ` + containerOfRaw + ` WHERE instr(CAST(raw AS TEXT), '"container":{') > 0`,
		} {
			if _, err := db.Exec(s); err != nil {
				return err
			}
		}
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_events_container ON events(container) WHERE container <> ''`)
	return err
}

// MaxSeq returns the highest seq ever stored, as far as is known.
func (l *Log) MaxSeq() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return 0
	}
	l.flushLocked()
	var m sql.NullInt64
	l.db.QueryRow(`SELECT max(seq) FROM events`).Scan(&m)
	n := uint64(m.Int64)
	if a := l.archiveFiles(); len(a) > 0 {
		var from, to uint64
		fmt.Sscanf(filepath.Base(a[len(a)-1]), "seg-%d-%d", &from, &to)
		n = max(n, to)
	}
	return n
}

// Append adds one record. It is saved at once, or soon with BatchDelay; an error
// may be about earlier records.
func (l *Log) Append(e Event) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return nil
	}
	if !l.autoInit {
		var m sql.NullInt64
		l.db.QueryRow(`SELECT max(seq) FROM events`).Scan(&m)
		l.autoSeq = uint64(m.Int64)
		if l.archived > 0 {
			// archived rows may hold higher seqs; keep the counter ahead
			l.autoSeq += uint64(l.archived)
		}
		l.autoInit = true
	}
	if e.Seq == 0 {
		l.autoSeq++
		e.Seq = l.autoSeq
	} else if e.Seq > l.autoSeq {
		l.autoSeq = e.Seq
	}
	return l.addLocked(e)
}

// Scan yields every record's raw bytes, newest-first or oldest-first, walking
// the live database and then the archive mini-databases. fn returning false
// stops the walk early (so reading only the newest N never touches archives).
func (l *Log) Scan(newestFirst bool, fn func(rec []byte) bool) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	l.flushLocked()
	open := l.db != nil
	archives := l.archiveFiles()
	l.mu.Unlock()
	if !open {
		return nil
	}
	db, err := l.reader()
	if err != nil {
		return err
	}
	order := "ASC"
	if newestFirst {
		order = "DESC"
		// newest archive first
		sort.Sort(sort.Reverse(sort.StringSlice(archives)))
	}
	cont, err := scanDB(db, "", order, fn)
	if err != nil || !cont {
		return err
	}
	for _, a := range archives {
		adb, cleanup, err := openArchive(a)
		if err != nil {
			continue
		}
		cont, err = scanDB(adb, "", order, fn)
		adb.Close()
		cleanup()
		if err != nil {
			return err
		}
		if !cont {
			return nil
		}
	}
	return nil
}

func scanDB(db *sql.DB, kind, order string, fn func([]byte) bool) (bool, error) {
	where, args := "", []any{}
	if kind != "" {
		where, args = "WHERE kind = ? ", []any{kind}
	}
	rows, err := db.Query(`SELECT raw FROM events `+where+`ORDER BY seq `+order, args...)
	if err != nil {
		return true, nil // a cold/corrupt archive should not abort the whole scan
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			continue
		}
		if !fn(raw) {
			return false, nil
		}
	}
	return true, rows.Err()
}

// Rotate runs a retention/archive pass immediately.
func (l *Log) Rotate() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return nil
	}
	err := l.flushLocked()
	l.evictLocked()
	return err
}

// Stats summarises the live database and archives.
func (l *Log) Stats() LogStats {
	if l == nil {
		return LogStats{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LogStats{}
	if l.db == nil {
		return st
	}
	l.flushLocked()
	var cnt int64
	for _, n := range l.counts {
		cnt += n
	}
	var minTs, maxTs sql.NullInt64
	l.db.QueryRow(`SELECT (SELECT min(ts) FROM events), (SELECT max(ts) FROM events)`).Scan(&minTs, &maxTs)
	st.Records = cnt + l.archived
	if maxTs.Valid {
		st.Newest = time.Unix(0, maxTs.Int64)
	}
	if v, ok := l.metaIntVal("oldest_ts"); ok && v > 0 {
		st.Oldest = time.Unix(0, v)
	} else if minTs.Valid {
		st.Oldest = time.Unix(0, minTs.Int64)
	}
	st.ActiveBytes = fileSize(filepath.Join(l.dir, logFileName))
	archives := l.archiveFiles()
	st.Segments = len(archives)
	for _, a := range archives {
		st.SealedBytes += fileSize(a)
	}
	return st
}

// Close saves what is waiting, flushes the WAL and closes the database.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return nil
	}
	unsaved := l.flushLocked()
	l.saveCounts()
	l.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if l.ins != nil {
		l.ins.Close()
	}
	err := l.db.Close()
	l.db = nil
	if l.ro != nil {
		l.ro.Close()
		l.ro = nil
	}
	if l.con != nil {
		l.con.Close()
		l.con = nil
	}
	return errors.Join(unsaved, err)
}

// ---------------------------------------------------------------- retention

// usedBytes is the size of the live database without its free pages. The file
// itself does not shrink when rows are deleted, only later (see vacuum).
func (l *Log) usedBytes() int64 {
	var pages, free, size int64
	l.db.QueryRow(`PRAGMA page_count`).Scan(&pages)
	l.db.QueryRow(`PRAGMA freelist_count`).Scan(&free)
	l.db.QueryRow(`PRAGMA page_size`).Scan(&size)
	return (pages - free) * size
}

// vacuum returns free pages to the file system. The pragma frees one page per
// step, so its (empty) rows have to be read to the end.
func (l *Log) vacuum() {
	rows, err := l.db.Query(`PRAGMA incremental_vacuum`)
	if err != nil {
		return
	}
	for rows.Next() {
	}
	rows.Close()
}

func (l *Log) evictLocked() {
	l.sinceEvict = 0
	l.lastEvict = time.Now()
	if l.cfg.MaxAge > 0 {
		cutoff := time.Now().Add(-l.cfg.MaxAge).UnixNano()
		l.archiveWhere("ts < ?", cutoff)
	}
	// Size-based: archive the oldest rows in chunks until under the cap.
	for l.cfg.MaxTotalBytes > 0 && l.usedBytes() > l.cfg.MaxTotalBytes {
		if !l.archiveOldestChunk() {
			break
		}
	}
	l.pruneArchives()
	l.vacuum()
	l.setMeta("archived_records", fmt.Sprintf("%d", l.archived))
}

// archiveWhere moves rows matching the predicate into a mini-database then
// deletes them. With Archive off it only deletes.
func (l *Log) archiveWhere(pred string, args ...any) {
	var n int64
	var minSeq, maxSeq, minTs sql.NullInt64
	l.db.QueryRow(`SELECT count(*), min(seq), max(seq), min(ts) FROM events WHERE `+pred, args...).
		Scan(&n, &minSeq, &maxSeq, &minTs)
	if n == 0 {
		return
	}
	if l.cfg.Archive {
		if err := l.writeArchive(pred, uint64(minSeq.Int64), uint64(maxSeq.Int64), args...); err != nil {
			return // leave the rows in place if archiving failed
		}
	}
	gone, err := countWhere(l.db, pred, args...)
	if err != nil {
		return
	}
	if _, err := l.db.Exec(`DELETE FROM events WHERE `+pred, args...); err != nil {
		return
	}
	for g, c := range gone {
		if l.counts[g] -= c; l.counts[g] <= 0 {
			delete(l.counts, g)
		}
	}
	l.archived += n
	if minTs.Valid {
		if cur, ok := l.metaIntVal("oldest_ts"); !ok || cur == 0 || minTs.Int64 < cur {
			l.setMeta("oldest_ts", fmt.Sprintf("%d", minTs.Int64))
		}
	}
}

// archiveOldestChunk archives roughly SegmentBytes worth of the oldest rows.
func (l *Log) archiveOldestChunk() bool {
	// Approximate a byte budget by average row size.
	var cnt int64
	for _, n := range l.counts {
		cnt += n
	}
	if cnt == 0 {
		return false
	}
	size := l.usedBytes()
	avg := size / max64(cnt, 1)
	chunk := l.cfg.SegmentBytes / max64(avg, 1)
	if chunk < 1 {
		chunk = 1
	}
	var cutSeq sql.NullInt64
	l.db.QueryRow(`SELECT max(seq) FROM (SELECT seq FROM events ORDER BY seq ASC LIMIT ?)`, chunk).Scan(&cutSeq)
	if !cutSeq.Valid {
		return false
	}
	before := l.archived
	l.archiveWhere("seq <= ?", cutSeq.Int64)
	return l.archived > before
}

// writeArchive copies the matching rows into archive/seg-<min>-<max>.db, then
// gzip-compresses it into a standalone mini-database file.
func (l *Log) writeArchive(pred string, minSeq, maxSeq uint64, args ...any) error {
	adir := filepath.Join(l.dir, archiveDir)
	if err := os.MkdirAll(adir, 0o700); err != nil {
		return err
	}
	base := fmt.Sprintf("seg-%020d-%020d", minSeq, maxSeq)
	tmp := filepath.Join(adir, base+".db")
	_ = os.Remove(tmp)
	if _, err := l.db.Exec(`ATTACH DATABASE ? AS ar`, tmp); err != nil {
		return err
	}
	err := func() error {
		// Establish the schema with no rows, then copy the matching rows.
		if _, err := l.db.Exec(`CREATE TABLE ar.events AS SELECT * FROM main.events WHERE 0=1`); err != nil {
			return err
		}
		if _, err := l.db.Exec(`INSERT INTO ar.events SELECT * FROM main.events WHERE `+pred, args...); err != nil {
			return err
		}
		return nil
	}()
	l.db.Exec(`DETACH DATABASE ar`)
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := gzipFile(tmp, tmp+".gz"); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Remove(tmp)
	return nil
}

func (l *Log) pruneArchives() {
	if l.cfg.MaxSegments <= 0 {
		return
	}
	files := l.archiveFiles()
	for len(files) > l.cfg.MaxSegments {
		os.Remove(files[0]) // oldest (names sort by seq range)
		files = files[1:]
	}
}

func (l *Log) archiveFiles() []string {
	files, _ := filepath.Glob(filepath.Join(l.dir, archiveDir, "seg-*"+archiveExt))
	sort.Strings(files)
	return files
}

// ---------------------------------------------------------------- QuerySQL

// QueryResult is a console query's columns and rows (values: nil, int64,
// float64, string, or []byte).
type QueryResult struct {
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
	RowsN   int      `json:"rows_n"`
}

// QuerySQL runs a single read-only SELECT against the live database over a
// dedicated read-only connection, capped at maxRows and a short deadline. It is
// the SQL console's entry point; writes are impossible on the read-only handle
// and a non-SELECT statement is rejected outright.
func (l *Log) QuerySQL(query string, maxRows int) (*QueryResult, error) {
	if l == nil || l.db == nil {
		return nil, fmt.Errorf("store: log not open")
	}
	q := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";"))
	if q == "" {
		return nil, fmt.Errorf("empty query")
	}
	low := strings.ToLower(q)
	if !strings.HasPrefix(low, "select") && !strings.HasPrefix(low, "with") {
		return nil, fmt.Errorf("only SELECT queries are allowed")
	}
	if strings.ContainsRune(q, ';') {
		return nil, fmt.Errorf("only a single statement is allowed")
	}
	if maxRows <= 0 || maxRows > 100000 {
		maxRows = 10000
	}
	l.Flush() // so that the newest records are found
	db, err := l.console()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	res := &QueryResult{Columns: cols, Rows: [][]any{}}
	var buffered int64 // bytes of string/blob cells held, to bound memory
	for rows.Next() {
		if len(res.Rows) >= maxRows {
			break
		}
		cells := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range cells {
			ptrs[i] = &cells[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		for i, c := range cells {
			switch v := c.(type) {
			case []byte:
				buffered += int64(len(v))
				cells[i] = string(v)
			case string:
				buffered += int64(len(v))
			}
		}
		if buffered > maxConsoleResult {
			return nil, fmt.Errorf("result too large (over %d MiB); add a LIMIT or select fewer/narrower columns", maxConsoleResult>>20)
		}
		res.Rows = append(res.Rows, cells)
	}
	res.RowsN = len(res.Rows)
	return res, rows.Err()
}

// ReplaceTable atomically replaces a snapshot table (DROP + CREATE + INSERT) in
// the live database, so inventory snapshots live beside events and the console
// can query them. The table and column names must be plain identifiers.
func (l *Log) ReplaceTable(name string, cols []Col, rows [][]any) error {
	if l == nil || l.db == nil {
		return nil
	}
	if !identOK(name) || len(cols) == 0 {
		return fmt.Errorf("store: invalid table %q", name)
	}
	var defs, names []string
	for _, c := range cols {
		if !identOK(c.Name) {
			return fmt.Errorf("store: invalid column %q", c.Name)
		}
		t := strings.ToUpper(c.Type)
		switch t {
		case "TEXT", "INTEGER", "REAL":
		default:
			t = "TEXT"
		}
		defs = append(defs, c.Name+" "+t)
		names = append(names, c.Name)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DROP TABLE IF EXISTS "` + name + `"`); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE TABLE "` + name + `" (` + strings.Join(defs, ", ") + `)`); err != nil {
		return err
	}
	if len(rows) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
		stmt, err := tx.Prepare(`INSERT INTO "` + name + `" (` + strings.Join(names, ",") + `) VALUES (` + ph + `)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rows {
			if len(r) != len(cols) {
				continue
			}
			if _, err := stmt.Exec(r...); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ---------------------------------------------------------------- helpers

func (l *Log) setMeta(k, v string) { l.db.Exec(`INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)`, k, v) }

func (l *Log) metaIntVal(k string) (int64, bool) {
	var s string
	if l.db.QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&s) != nil {
		return 0, false
	}
	var v int64
	if _, err := fmt.Sscan(s, &v); err != nil {
		return 0, false
	}
	return v, true
}

func openArchive(gzPath string) (*sql.DB, func(), error) {
	f, err := os.Open(gzPath)
	if err != nil {
		return nil, func() {}, err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return nil, func() {}, err
	}
	defer gr.Close()
	tmp, err := os.CreateTemp("", "perch-archive-*.db")
	if err != nil {
		return nil, func() {}, err
	}
	if _, err := io.Copy(tmp, gr); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return nil, func() {}, err
	}
	tmp.Close()
	db, err := sql.Open("sqlite3", archiveDSN(tmp.Name()))
	if err != nil {
		os.Remove(tmp.Name())
		return nil, func() {}, err
	}
	return db, func() { db.Close(); os.Remove(tmp.Name()) }, nil
}

func gzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(out)
	if _, err := io.Copy(gw, in); err != nil {
		gw.Close()
		out.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// writeFileAtomic writes data to a temp file in the same directory and renames
// it over path, so a reader never sees a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	// Otherwise a power failure can leave an empty file.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func fileSize(path string) int64 {
	if fi, err := os.Stat(path); err == nil {
		return fi.Size()
	}
	return 0
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func identOK(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}
