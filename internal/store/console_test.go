package store

import (
	"strings"
	"testing"
)

// TestQuerySQLMemoryBounded makes sure a read-only console query cannot be used
// to exhaust memory: a huge single value is rejected by the per-value limit, and
// a wide row of large values is rejected by the cumulative budget.
func TestQuerySQLMemoryBounded(t *testing.T) {
	l, err := openLog(t.TempDir(), LogConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// One value far larger than maxConsoleValue: SQLite must refuse to build it.
	if _, err := l.QuerySQL("select hex(randomblob(200000000))", 1000); err == nil {
		t.Error("a 400 MB value was allowed; SQLITE_LIMIT_LENGTH not in effect")
	}

	// Many values each under the per-value cap but together over the budget.
	cols := make([]string, 64)
	for i := range cols {
		cols[i] = "hex(randomblob(8000000))" // ~16 MB each → ~1 GB total
	}
	_, err = l.QuerySQL("select "+strings.Join(cols, ","), 1000)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("wide row not bounded: %v", err)
	}

	// A normal query still works.
	res, err := l.QuerySQL("select 1 as n, 'ok' as s", 10)
	if err != nil || res.RowsN != 1 {
		t.Fatalf("normal query broke: %v %+v", err, res)
	}
}
