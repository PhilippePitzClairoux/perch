package timeline

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

// The database must give the same answers as the walk through memory.
func TestDatabaseAnswersLikeMemory(t *testing.T) {
	db, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mem, _ := New(Config{Max: 5000})
	base := time.Now().Add(-50 * time.Minute).Truncate(time.Second)
	web := &event.Containment{Runtime: "docker", ID: "0123456789abcdef", Name: "web", Image: "nginx:1.27", Verified: true}
	for _, s := range []*Store{db, mem} {
		for i := range 2500 {
			ev := mkEvent(uint32(100+i%7), []string{"curl", "bash", "100%_x"}[i%3], "/usr/bin/x")
			ev.Hdr().Time = base.Add(time.Duration(i) * time.Second)
			if i%5 == 0 {
				ev.Hdr().Container = web
			}
			s.AppendEvent(ev)
			if i%50 == 0 {
				s.AppendAlert(detect.Alert{Time: ev.Hdr().Time, Rule: detect.Meta{ID: fmt.Sprint("RULE_", i%4)}, Excluded: i%100 == 0,
					Severity: detect.Severity(i / 50 % 5), PID: ev.Hdr().PID, Comm: ev.Hdr().Comm, Message: `said "hi" <there>`, Container: ev.Hdr().Container})
			}
		}
		s.append(Record{Time: base.Add(2500 * time.Second), Kind: KindResponse, Type: "kill", PID: 100, Summary: "killed", Raw: []byte("{}")})
	}
	for _, f := range []Filter{
		{}, {Limit: 7, Offset: 13}, {Offset: 9999},
		{Kinds: []string{KindAlert}}, {Kinds: []string{KindAlert, KindResponse}, Limit: 500},
		{Types: []string{"RULE_0", "RULE_2"}}, {MinSeverity: "high"}, {MinSeverity: "info"},
		{PID: 103, HasPID: true, Limit: 2000}, {Container: "host"}, {Container: "any"}, {Container: "web"},
		{Container: "nginx"}, {Container: "0123456789ab"}, {Container: "none"},
		{Text: "CURL"}, {Text: "100%_x"}, {Text: "%"}, {Text: `"hi" <th`}, {Text: "nothing like it"},
		{Since: base.Add(time.Minute), Until: base.Add(2 * time.Minute)},
		{Kinds: []string{KindEvent}, Container: "web", Text: "bash", Offset: 3},
	} {
		got, want := db.Query(f), mem.Query(f)
		if got.Total != want.Total || got.Matched != want.Matched || len(got.Records) != len(want.Records) {
			t.Errorf("%+v: got %d/%d (%d), want %d/%d (%d)", f, got.Matched, got.Total, len(got.Records), want.Matched, want.Total, len(want.Records))
			continue
		}
		for i := range got.Records {
			if got.Records[i].Seq != want.Records[i].Seq {
				t.Errorf("%+v: record %d is %d, want %d", f, i, got.Records[i].Seq, want.Records[i].Seq)
				break
			}
		}
		for _, s := range []*Store{db, mem} {
			g := f
			g.Limit = 100000
			n, last := 0, uint64(1<<60)
			s.Each(g, func(r *Record) bool {
				if r.Seq >= last {
					t.Fatalf("%+v: export repeats %d after %d", f, r.Seq, last)
				}
				last = r.Seq
				n++
				return true
			})
			if w := max(want.Matched-f.Offset, 0); n != w {
				t.Errorf("%+v: exported %d, want %d", f, n, w)
			}
		}
	}
	a, b := db.Stats(), mem.Stats()
	if !a.Oldest.Equal(*b.Oldest) || !a.Newest.Equal(*b.Newest) {
		t.Errorf("span %v-%v, want %v-%v", a.Oldest, a.Newest, b.Oldest, b.Newest)
	}
	a.Capacity, a.Oldest, a.Newest = b.Capacity, b.Oldest, b.Newest
	if !reflect.DeepEqual(a, b) {
		t.Errorf("stats\n%+v, want\n%+v", a, b)
	}
	for _, w := range []time.Duration{0, 10 * time.Minute, time.Hour} {
		x, y := db.Series(w, 30), mem.Series(w, 30)
		for i := range y.Buckets {
			x.Buckets[i].T, y.Buckets[i].T = time.Time{}, time.Time{}
		}
		if !reflect.DeepEqual(x.Buckets, y.Buckets) {
			t.Errorf("series %v\n%+v, want\n%+v", w, x.Buckets, y.Buckets)
		}
	}
	started := map[uint32]time.Time{100: base, 101: base.Add(20 * time.Minute), 102: time.Now()}
	x, y := db.AlertCountsByPID(started), mem.AlertCountsByPID(started)
	if !reflect.DeepEqual(x, y) || x[100] == 0 || x[101] == 0 || x[101] >= x[100] || x[102] != 0 {
		t.Errorf("alerts by pid %v, want %v", x, y)
	}
}
