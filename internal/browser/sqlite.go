package browser

// A tiny, read-only SQLite3 reader — just enough to walk a table B-tree and
// pull rows out of a browser history database, in pure Go with no cgo and no
// external dependency. It understands the file header, table B-tree pages
// (interior and leaf), the record format with its serial types, overflow
// chains for long values (URLs easily overflow a page), and a committed-WAL
// overlay so history can still be read while the browser is running and has
// the newest visits sitting in the write-ahead log.
//
// It is deliberately narrow: it reads, never writes; it ignores indexes,
// collation and type affinity; and every walk is bounded so a corrupt or
// hostile file cannot make it loop or allocate without limit. Anything it
// cannot make sense of surfaces as an error, never a panic.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	sqliteMagic   = "SQLite format 3\x00"
	maxPagesWalk  = 1 << 20 // guard against cyclic/corrupt B-trees
	maxRecordCols = 512
	maxPayload    = 32 << 20 // 32 MiB ceiling on a single assembled record
)

var errNotSQLite = errors.New("not a SQLite database")

// sqlite is a parsed, read-only database image held in memory.
type sqlite struct {
	data     []byte
	pageSize int
	usable   int            // page size minus reserved per-page bytes
	wal      map[int][]byte // committed WAL frames: page number -> page bytes
}

// openSQLite parses the main database image, optionally overlaid with the
// committed contents of its write-ahead log (pass nil for none).
func openSQLite(main, wal []byte) (*sqlite, error) {
	if len(main) < 100 || string(main[:16]) != sqliteMagic {
		return nil, errNotSQLite
	}
	ps := int(binary.BigEndian.Uint16(main[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps&(ps-1) != 0 {
		return nil, fmt.Errorf("bad page size %d", ps)
	}
	reserved := int(main[20])
	usable := ps - reserved
	if usable < 480 {
		return nil, fmt.Errorf("usable page size too small (%d)", usable)
	}
	db := &sqlite{data: main, pageSize: ps, usable: usable}
	if len(wal) > 0 {
		db.wal = walOverlay(wal, ps)
	}
	return db, nil
}

// page returns the bytes of page n (1-indexed), preferring a committed WAL
// frame when one exists.
func (db *sqlite) page(n int) ([]byte, error) {
	if n < 1 {
		return nil, fmt.Errorf("bad page number %d", n)
	}
	if p, ok := db.wal[n]; ok {
		return p, nil
	}
	start := (n - 1) * db.pageSize
	if start+db.pageSize > len(db.data) {
		return nil, fmt.Errorf("page %d past end of file", n)
	}
	return db.data[start : start+db.pageSize], nil
}

// masterRow is one row of the sqlite_master schema table.
type masterRow struct {
	Type, Name, TblName, SQL string
	RootPage                 int
}

// master reads the schema table (rooted at page 1).
func (db *sqlite) master() ([]masterRow, error) {
	var rows []masterRow
	err := db.walk(1, func(_ int64, vals []any) bool {
		if len(vals) < 5 {
			return true
		}
		rows = append(rows, masterRow{
			Type:     asText(vals[0]),
			Name:     asText(vals[1]),
			TblName:  asText(vals[2]),
			RootPage: int(asInt(vals[3])),
			SQL:      asText(vals[4]),
		})
		return true
	})
	return rows, err
}

// table locates a table by name and returns its root page and column names,
// parsed from the CREATE TABLE statement.
func (db *sqlite) table(name string) (root int, cols []string, err error) {
	rows, err := db.master()
	if err != nil {
		return 0, nil, err
	}
	for _, r := range rows {
		if r.Type == "table" && strings.EqualFold(r.Name, name) {
			return r.RootPage, columnsFromDDL(r.SQL), nil
		}
	}
	return 0, nil, fmt.Errorf("table %q not found", name)
}

// scan walks every row of the table rooted at `root`, calling fn with each
// row's decoded column values until fn returns false or the table ends.
func (db *sqlite) scan(root int, fn func(rowid int64, vals []any) bool) error {
	return db.walk(root, fn)
}

func (db *sqlite) walk(root int, fn func(rowid int64, vals []any) bool) error {
	visited := 0
	seen := map[int]bool{}
	var rec func(pageNum int) (bool, error)
	rec = func(pageNum int) (bool, error) {
		if seen[pageNum] {
			return true, nil // already visited; skip (corrupt/cyclic)
		}
		seen[pageNum] = true
		if visited++; visited > maxPagesWalk {
			return false, errors.New("page walk limit exceeded")
		}
		pg, err := db.page(pageNum)
		if err != nil {
			return false, err
		}
		hdr := 0
		if pageNum == 1 {
			hdr = 100 // page 1 carries the 100-byte file header first
		}
		if hdr+12 > len(pg) {
			return false, errors.New("short b-tree page")
		}
		typ := pg[hdr]
		ncell := int(binary.BigEndian.Uint16(pg[hdr+3 : hdr+5]))
		switch typ {
		case 0x0d: // leaf table
			ptrArr := hdr + 8
			for i := 0; i < ncell; i++ {
				off := ptrArr + 2*i
				if off+2 > len(pg) {
					return false, errors.New("cell pointer past page")
				}
				cell := int(binary.BigEndian.Uint16(pg[off : off+2]))
				rowid, payload, err := db.leafCell(pg, cell)
				if err != nil {
					return false, err
				}
				vals, err := decodeRecord(payload)
				if err != nil {
					return false, err
				}
				if !fn(rowid, vals) {
					return false, nil
				}
			}
			return true, nil
		case 0x05: // interior table
			ptrArr := hdr + 12
			for i := 0; i < ncell; i++ {
				off := ptrArr + 2*i
				if off+2 > len(pg) {
					return false, errors.New("cell pointer past page")
				}
				cell := int(binary.BigEndian.Uint16(pg[off : off+2]))
				if cell+4 > len(pg) {
					return false, errors.New("interior cell past page")
				}
				child := int(binary.BigEndian.Uint32(pg[cell : cell+4]))
				if cont, err := rec(child); err != nil || !cont {
					return cont, err
				}
			}
			right := int(binary.BigEndian.Uint32(pg[hdr+8 : hdr+12]))
			return rec(right)
		default:
			return false, fmt.Errorf("not a table b-tree page (type %#x)", typ)
		}
	}
	_, err := rec(root)
	return err
}

// leafCell returns the rowid and fully assembled payload of a leaf-table cell,
// following any overflow-page chain.
func (db *sqlite) leafCell(pg []byte, cell int) (int64, []byte, error) {
	p := cell
	plen, n := uvarint(pg[p:])
	if n <= 0 {
		return 0, nil, errors.New("bad payload length varint")
	}
	p += n
	rowid, n := varint(pg[p:])
	if n <= 0 {
		return 0, nil, errors.New("bad rowid varint")
	}
	p += n
	if plen > maxPayload {
		return 0, nil, fmt.Errorf("payload too large (%d)", plen)
	}
	total := int(plen)

	U := db.usable
	maxLocal := U - 35
	if total <= maxLocal {
		if p+total > len(pg) {
			return 0, nil, errors.New("payload past page")
		}
		return rowid, pg[p : p+total], nil
	}
	// Overflow. Compute how much lives on this page.
	minLocal := (U-12)*32/255 - 23
	local := minLocal + (total-minLocal)%(U-4)
	if local > maxLocal {
		local = minLocal
	}
	if p+local+4 > len(pg) {
		return 0, nil, errors.New("overflow cell past page")
	}
	out := make([]byte, 0, total)
	out = append(out, pg[p:p+local]...)
	next := int(binary.BigEndian.Uint32(pg[p+local : p+local+4]))
	guard := 0
	for next != 0 && len(out) < total {
		if guard++; guard > maxPagesWalk {
			return 0, nil, errors.New("overflow chain too long")
		}
		opg, err := db.page(next)
		if err != nil {
			return 0, nil, err
		}
		next = int(binary.BigEndian.Uint32(opg[0:4]))
		take := U - 4
		if rem := total - len(out); rem < take {
			take = rem
		}
		if 4+take > len(opg) {
			return 0, nil, errors.New("overflow content past page")
		}
		out = append(out, opg[4:4+take]...)
	}
	if len(out) != total {
		return 0, nil, errors.New("overflow chain ended early")
	}
	return rowid, out, nil
}

// decodeRecord decodes a SQLite record (header of serial types + body) into a
// slice of Go values: nil, int64, float64, string or []byte.
func decodeRecord(rec []byte) ([]any, error) {
	hlen, n := uvarint(rec)
	if n <= 0 || int(hlen) > len(rec) {
		return nil, errors.New("bad record header length")
	}
	// Collect serial types from the header region.
	var types []uint64
	for p := n; p < int(hlen); {
		st, m := uvarint(rec[p:])
		if m <= 0 {
			return nil, errors.New("bad serial type varint")
		}
		p += m
		types = append(types, st)
		if len(types) > maxRecordCols {
			return nil, errors.New("too many columns")
		}
	}
	vals := make([]any, 0, len(types))
	body := int(hlen)
	for _, st := range types {
		v, sz, err := decodeSerial(st, rec[body:])
		if err != nil {
			return nil, err
		}
		body += sz
		vals = append(vals, v)
	}
	return vals, nil
}

// decodeSerial decodes one value of serial type st from the front of b,
// returning the value and how many bytes it consumed.
func decodeSerial(st uint64, b []byte) (any, int, error) {
	switch {
	case st == 0:
		return nil, 0, nil
	case st == 8:
		return int64(0), 0, nil
	case st == 9:
		return int64(1), 0, nil
	case st >= 1 && st <= 6:
		sz := map[uint64]int{1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[st]
		if sz > len(b) {
			return nil, 0, errors.New("integer past record")
		}
		return beSigned(b[:sz]), sz, nil
	case st == 7:
		if len(b) < 8 {
			return nil, 0, errors.New("float past record")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b[:8])), 8, nil
	case st >= 12 && st%2 == 0: // blob
		sz := int((st - 12) / 2)
		if sz > len(b) {
			return nil, 0, errors.New("blob past record")
		}
		return append([]byte(nil), b[:sz]...), sz, nil
	case st >= 13: // text
		sz := int((st - 13) / 2)
		if sz > len(b) {
			return nil, 0, errors.New("text past record")
		}
		return string(b[:sz]), sz, nil
	default:
		return nil, 0, fmt.Errorf("reserved serial type %d", st)
	}
}

// beSigned reads a big-endian two's-complement signed integer of len(b) bytes.
func beSigned(b []byte) int64 {
	var u uint64
	for _, c := range b {
		u = u<<8 | uint64(c)
	}
	bits := uint(len(b) * 8)
	if bits < 64 && u&(1<<(bits-1)) != 0 {
		u |= ^uint64(0) << bits // sign-extend
	}
	return int64(u)
}

// uvarint reads a SQLite varint (1-9 bytes, big-endian base-128; the 9th byte
// contributes all 8 bits) as unsigned. Returns the value and bytes consumed,
// or n<=0 on error.
func uvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9 && i < len(b); i++ {
		c := b[i]
		if i == 8 {
			v = v<<8 | uint64(c)
			return v, 9
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// varint reads a SQLite varint as signed (two's complement of the 64-bit
// unsigned value).
func varint(b []byte) (int64, int) {
	u, n := uvarint(b)
	return int64(u), n
}

// walOverlay parses a write-ahead log and returns the committed page images:
// page number -> latest committed page bytes. Frames are accepted only while
// their salts match the WAL header's, and page updates become visible only at
// a commit frame (one whose "database size after commit" field is non-zero),
// which matches SQLite's own definition of what a reader may see.
func walOverlay(wal []byte, pageSize int) map[int][]byte {
	if len(wal) < 32 {
		return nil
	}
	magic := binary.BigEndian.Uint32(wal[0:4])
	if magic != 0x377f0682 && magic != 0x377f0683 {
		return nil
	}
	if int(binary.BigEndian.Uint32(wal[8:12])) != pageSize {
		return nil // WAL page size disagrees with the DB; ignore it
	}
	salt := wal[16:24]
	committed := map[int][]byte{}
	pending := map[int][]byte{}
	frameSize := 24 + pageSize
	for off := 32; off+frameSize <= len(wal); off += frameSize {
		fh := wal[off : off+24]
		if string(fh[8:16]) != string(salt) {
			break // end of the valid log for this checkpoint generation
		}
		pageNum := int(binary.BigEndian.Uint32(fh[0:4]))
		dbSize := binary.BigEndian.Uint32(fh[4:8])
		data := append([]byte(nil), wal[off+24:off+frameSize]...)
		if pageNum >= 1 {
			pending[pageNum] = data
		}
		if dbSize != 0 { // commit frame: publish everything pending
			for p, d := range pending {
				committed[p] = d
			}
			pending = map[int][]byte{}
		}
	}
	if len(committed) == 0 {
		return nil
	}
	return committed
}

// columnsFromDDL extracts column names, in order, from a CREATE TABLE
// statement. It is intentionally forgiving: it reads the parenthesised column
// list and takes the first identifier of each top-level comma-separated clause,
// skipping table-level constraints (PRIMARY/UNIQUE/CHECK/FOREIGN/CONSTRAINT).
func columnsFromDDL(ddl string) []string {
	i := strings.IndexByte(ddl, '(')
	j := strings.LastIndexByte(ddl, ')')
	if i < 0 || j <= i {
		return nil
	}
	body := ddl[i+1 : j]
	var cols []string
	depth := 0
	start := 0
	flush := func(seg string) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return
		}
		name := firstIdent(seg)
		switch strings.ToUpper(name) {
		case "", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
			return
		}
		cols = append(cols, name)
	}
	for k := 0; k < len(body); k++ {
		switch body[k] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				flush(body[start:k])
				start = k + 1
			}
		}
	}
	flush(body[start:])
	return cols
}

// firstIdent returns the first identifier of a column definition, unquoting a
// "double", `back` or [bracket] quoted name.
func firstIdent(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	switch s[0] {
	case '"', '`':
		if e := strings.IndexByte(s[1:], s[0]); e >= 0 {
			return s[1 : 1+e]
		}
	case '[':
		if e := strings.IndexByte(s, ']'); e >= 0 {
			return s[1:e]
		}
	}
	end := strings.IndexAny(s, " \t\r\n(")
	if end < 0 {
		return s
	}
	return s[:end]
}

// asText returns a value as a string when it is textual, else "".
func asText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

// asInt returns a value as an int64 when it is integral or a float, else 0.
func asInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	}
	return 0
}
