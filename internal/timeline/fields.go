package timeline

import (
	"cmp"
	"database/sql"
	"encoding"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

// field is something that a query can ask about.
type field struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"` // string, text, number, true or false, address, severity, time or any
	About  string `json:"about,omitempty"`
	places []place
}

// place is where a field is found in a record.
type place struct {
	// types are the events that have the field there. Without inAlert, it is
	// in those events; with it, in the alerts and responses, or in the events
	// within them.
	types   []string
	inAlert bool
	path    string // in the JSON of the record, without $.
	array   bool   // the values are the elements of the array at path
	sub     string // the member of each element, if they are objects
	column  string // in place of the path
	joined  bool   // the elements of the array, joined with spaces
}

const everywhere = "" // in types: any record

func (p *place) json() string {
	return "json_extract(CAST(raw AS TEXT), '$." + p.path + "')"
}

func quoteList(vs []string) string { return "'" + strings.Join(vs, "', '") + "'" }

// value is SQL for the value of a place that is not an array.
func (p *place) value() string {
	switch {
	case p.column != "":
		return p.column
	case p.joined:
		return "(SELECT group_concat(value, ' ') FROM json_each(CAST(raw AS TEXT), '$." + p.path + "'))"
	}
	return p.json()
}

func (f *field) sql(t *test) (string, []any) {
	var conds, inAlert []string
	var args, alertArgs []any
	for i := range f.places {
		p := &f.places[i]
		var c string
		var as []any
		if p.array {
			v := "e.value"
			if p.sub != "" {
				v = "json_extract(e.value, '$." + p.sub + "')"
			}
			c, as = t.sql(v)
			c = "EXISTS (SELECT 1 FROM json_each(CAST(raw AS TEXT), '$." + p.path + "') AS e WHERE " + c + ")"
		} else {
			c, as = t.sql(p.value())
		}
		switch {
		case p.inAlert:
			if t.missingCounts() && len(p.types) > 0 {
				c = "(json_extract(CAST(raw AS TEXT), '$.raw.event.type') IN (" + quoteList(p.types) + ") AND " + c + ")"
			}
			inAlert, alertArgs = append(inAlert, c), append(alertArgs, as...)
			continue
		case p.types[0] != everywhere:
			c = "(kind = 'event' AND type IN (" + quoteList(p.types) + ") AND " + c + ")"
		}
		conds, args = append(conds, c), append(args, as...)
	}
	if len(inAlert) > 0 {
		conds = append(conds, "(kind <> 'event' AND ("+strings.Join(inAlert, " OR ")+"))")
		args = append(args, alertArgs...)
	}
	return "(" + strings.Join(conds, " OR ") + ")", args
}

// missingCounts reports whether a missing value matches: false is left out of
// the JSON.
func (t *test) missingCounts() bool { return t.kind == "true or false" && t.op == ":" && !t.truth }

// applies reports whether a record in memory can have the field at p.
func (p *place) applies(r *Record, m map[string]any, t *test) bool {
	switch {
	case p.inAlert:
		if t.missingCounts() && len(p.types) > 0 {
			typ, _ := dig(m, "raw.event.type").(string)
			return r.Kind != KindEvent && slices.Contains(p.types, typ)
		}
		return r.Kind != KindEvent
	case p.types[0] == everywhere:
		return true
	}
	return r.Kind == KindEvent && slices.Contains(p.types, r.Type)
}

// values returns what is at p in a decoded record; a nil if nothing is.
func (p *place) values(m map[string]any) []any {
	v := dig(m, p.path)
	if !p.array && !p.joined {
		return []any{v}
	}
	var out []any
	switch x := v.(type) {
	case []any:
		out = slices.Clone(x)
	case map[string]any:
		out = slices.Collect(maps.Values(x))
	}
	if p.joined {
		if out == nil {
			return []any{nil}
		}
		return []any{strings.TrimSuffix(fmt.Sprintln(out...), "\n")}
	}
	if p.sub != "" {
		for i, e := range out {
			o, _ := e.(map[string]any)
			out[i] = dig(o, p.sub)
		}
	}
	return out
}

func dig(m map[string]any, path string) any {
	var v any = m
	for part := range strings.SplitSeq(path, ".") {
		o, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = o[part]
	}
	return v
}

// about describes the fields whose name does not say enough.
var about = map[string]string{
	"time": "when it happened, like now-15m or 2026-12-31", "kind": "event, alert or response", "severity": "of an alert; >= medium works too",
	"type": "exec, net, dns, …, or the ID of the rule of an alert", "pid": "process ID", "ppid": "ID of the parent process", "uid": "user ID", "comm": "name of the process",
	"summary": "the description in the last column", "mitre": "ATT&CK technique of an alert, like T1059*", "excluded": "an exclusion matched the alert", "deleted": "the program, or the file it is about, was not on disk any more",
	"container": "ID, name or image; * for any", "rule": "ID or name of the rule of an alert", "exe": "path of the program that ran", "cmdline": "command line, or a part of it",
	"path": "file that was used", "path2": "new name or link target", "filename": "program that was started", "args": "one argument", "op": "what was done, like open or chmod",
	"syscall": "name of the system call", "dst": "address connected to; 10.0.0.0/8 works too", "src": "own address of a connection", "dst_port": "port connected to", "dir": "connect, accept, …",
	"query": "name looked up in DNS", "answers.data": "address or other answer from DNS", "server": "DNS server asked", "program": "program that used DNS", "status": "result of a DNS lookup, like NXDOMAIN",
	"ancestry_info.comm": "name of the process or any of its parents", "ancestry_info.cmdline": "command line of the process or any of its parents",
	"asked_by": "program a DNS service asked for", "duration_ms": "time until the DNS answer", "message": "text of an alert", "ret": "result of the system call",
}

// textFields hold long texts, of which a query gives a part.
var textFields = map[string]bool{"summary": true, "message": true, "cmdline": true, "ancestry_info.cmdline": true, "rule.name": true}

// detailFields are the details of alerts that can be asked for without
// "details." before them.
var detailFields = []string{"path", "sha256", "signature", "package", "owner", "domain", "indicator", "reason", "library", "interval", "count", "source"}

var aliases = map[string]string{"@timestamp": "time", "timestamp": "time"}

var fieldTable = sync.OnceValue(buildFields)

func buildFields() map[string]*field {
	fields := map[string]*field{}
	column := func(name, kind, col string) {
		fields[name] = &field{Name: name, Kind: kind, places: []place{{types: []string{everywhere}, path: name, column: col}}}
	}
	column("time", "time", "ts")
	column("kind", "string", "kind")
	column("type", "string", "type")
	column("severity", "severity", "severity")
	column("pid", "number", "nullif(pid, 0)")
	column("ppid", "number", "nullif(ppid, 0)")
	column("uid", "number", "uid")
	column("comm", "string", "comm")
	column("summary", "text", "summary")
	column("excluded", "true or false", "nullif(excluded, 0)")
	fields["deleted"] = &field{Name: "deleted", Kind: "true or false", places: []place{{types: []string{everywhere}, path: "deleted"}}}
	fields["mitre"] = &field{Name: "mitre", Kind: "string", places: []place{{types: []string{everywhere}, path: "mitre", array: true}}}
	ct := &field{Name: "container", Kind: "string"}
	for _, part := range []string{"id", "name", "image", "runtime"} {
		p := place{types: []string{everywhere}, path: "container." + part}
		fields["container."+part] = &field{Name: "container." + part, Kind: "string", places: []place{p}}
		if part != "runtime" {
			ct.places = append(ct.places, p)
		}
	}
	fields["container"] = ct
	fixed := maps.Clone(fields)

	add := func(name, kind string, p place) {
		if fixed[name] != nil || strings.HasPrefix(name, "container.") {
			return
		}
		f := fields[name]
		if f == nil {
			f = &field{Name: name, Kind: kind}
			fields[name] = f
		}
		if f.Kind != kind {
			f.Kind = "any"
		}
		for i := range f.places {
			q := &f.places[i]
			if q.path == p.path && q.sub == p.sub && q.inAlert == p.inAlert && q.array == p.array {
				q.types = append(q.types, p.types...)
				return
			}
		}
		f.places = append(f.places, p)
	}
	// from adds every member of a type at root.
	from := func(t reflect.Type, root string, p place) {
		walkJSON(t, "", func(name, array, sub, kind string) {
			q := p
			q.path = root + name
			full := name
			if array != "" {
				q.path, q.array, q.sub = root+array, true, sub
			}
			q.types = slices.Clone(p.types)
			add(full, kind, q)
		})
	}
	for _, x := range []struct {
		t event.Type
		v any
	}{
		{event.TypeExec, event.Exec{}}, {event.TypeExit, event.Exit{}}, {event.TypeFork, event.Fork{}}, {event.TypeSyscall, event.Syscall{}},
		{event.TypeNet, event.Net{}}, {event.TypeFile, event.File{}}, {event.TypeEnforce, event.Enforce{}}, {event.TypeSecurity, event.Security{}},
		{event.TypeDNS, event.DNS{}},
	} {
		types := []string{x.t.String()}
		from(reflect.TypeOf(x.v), "raw.", place{types: types})
		from(reflect.TypeOf(x.v), "raw.event.", place{types: types, inAlert: true})
	}
	from(reflect.TypeOf(detect.Alert{}), "raw.", place{inAlert: true})
	for _, d := range detailFields {
		kind := "string"
		if f := fields[d]; f != nil {
			kind = f.Kind
		}
		add(d, kind, place{inAlert: true, path: "raw.details." + d})
	}

	// What means the same is found under one name.
	exec := []string{event.TypeExec.String()}
	add("exe", "string", place{types: exec, path: "raw.filename"})
	add("cmdline", "string", place{types: exec, path: "raw.args", joined: true})
	add("syscall", "string", place{types: []string{event.TypeSyscall.String()}, path: "raw.name"})
	add("syscall", "string", place{inAlert: true, path: "raw.syscall.name"})
	add("rule", "text", place{inAlert: true, path: "raw.rule.id"})
	add("rule", "text", place{inAlert: true, path: "raw.rule.name"})
	for name, f := range fields {
		f.About = about[name]
		if textFields[name] {
			f.Kind = "text"
		}
	}
	return fields
}

var (
	timeType = reflect.TypeFor[time.Time]()
	addrType = reflect.TypeFor[netip.Addr]()
	textType = reflect.TypeFor[encoding.TextMarshaler]()
)

// walkJSON calls fn for every value in the JSON of a type. For those in an
// array, it gives the path of the array and that within an element.
func walkJSON(t reflect.Type, prefix string, fn func(name, array, sub, kind string)) {
	for i := range t.NumField() {
		sf := t.Field(i)
		tag, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		if sf.Anonymous && tag == "" {
			walkJSON(sf.Type, prefix, fn)
			continue
		}
		if !sf.IsExported() || tag == "-" || tag == "" {
			continue
		}
		ft, name := sf.Type, prefix+tag
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		kind := jsonKind(ft)
		switch {
		case kind != "":
			fn(name, "", "", kind)
		case ft.Kind() == reflect.Struct:
			walkJSON(ft, name+".", fn)
		case ft.Kind() == reflect.Slice || ft.Kind() == reflect.Array || ft.Kind() == reflect.Map && ft.Elem().Kind() != reflect.Interface:
			if k := jsonKind(ft.Elem()); k != "" {
				fn(name, name, "", k)
			} else if ft.Elem().Kind() == reflect.Struct {
				walkJSON(ft.Elem(), "", func(sub, array, _, k string) {
					if array == "" {
						fn(name+"."+sub, name, sub, k)
					}
				})
			}
		}
	}
}

func jsonKind(t reflect.Type) string {
	switch {
	case t == timeType:
		return "string"
	case t == addrType:
		return "address"
	case t.Implements(textType) || reflect.PointerTo(t).Implements(textType):
		return "string"
	}
	switch t.Kind() {
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return "number"
	}
	return ""
}

var detailName = regexp.MustCompile(`^details(\.[A-Za-z0-9_]{1,64}){1,4}$`)

// lookupField returns nil and similar names if there is no such field.
func lookupField(name string) (*field, string) {
	fields, low := fieldTable(), strings.ToLower(name)
	if a, ok := aliases[low]; ok {
		low = a
	}
	if f := fields[low]; f != nil {
		return f, ""
	}
	if detailName.MatchString(name) { // whatever a rule adds
		return &field{Name: name, Kind: "any", places: []place{{inAlert: true, path: "raw." + name}}}, ""
	}
	var like []string
	for n := range fields {
		if len(low) > 1 && (strings.Contains(n, low) || strings.Contains(low, n)) {
			like = append(like, n)
		}
	}
	if len(like) == 0 {
		return nil, ""
	}
	slices.SortFunc(like, func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) })
	return nil, " (similar: " + strings.Join(like[:min(len(like), 4)], ", ") + ")"
}

// handleFields lists the fields for the search box of the Timeline.
func (s *Server) handleFields(w http.ResponseWriter, r *http.Request) {
	fields := slices.Collect(maps.Values(fieldTable()))
	slices.SortFunc(fields, func(a, b *field) int { return strings.Compare(a.Name, b.Name) })
	writeJSON(w, map[string]any{"fields": fields})
}

// recentRows is how many records are looked at to suggest values.
const recentRows = 10000

// handleValues suggests values for a field, from recent records.
func (s *Server) handleValues(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	values := []string{}
	if f, _ := lookupField(q.Get("field")); f != nil {
		switch f.Kind {
		case "true or false":
			values = []string{"true", "false"}
		case "severity":
			values = []string{"critical", "high", "medium", "low", "info"}
		case "time":
			values = []string{"now-15m", "now-1h", "now-24h", "now-7d"}
		default:
			values = append(values, s.store.recentValues(f, q.Get("start"))...)
		}
	}
	writeJSON(w, map[string]any{"values": values})
}

// recentValues returns the most common recent values that begin with start.
func (s *Store) recentValues(f *field, start string) (out []string) {
	if s == nil || s.log == nil {
		return nil
	}
	var from, vals []string
	for i := range f.places {
		p := &f.places[i]
		if p.array {
			continue
		}
		vals = append(vals, p.value())
		switch {
		case p.inAlert:
			from = append(from, "kind <> 'event'")
		case p.types[0] == everywhere:
			from = append(from, "1")
		default:
			from = append(from, "(kind = 'event' AND type IN ("+quoteList(p.types)+"))")
		}
	}
	if len(vals) == 0 {
		return nil
	}
	s.log.Rows(func(r *sql.Rows) error {
		var v string
		err := r.Scan(&v)
		out = append(out, v)
		return err
	}, `SELECT CAST(v AS TEXT) FROM (SELECT coalesce(`+strings.Join(append(vals, "NULL"), ", ")+`) AS v
			FROM events WHERE `+strings.Join(from, " OR ")+` ORDER BY seq DESC LIMIT ?)
		WHERE v IS NOT NULL AND CAST(v AS TEXT) LIKE ? ESCAPE '\' AND length(v) BETWEEN 1 AND 200 GROUP BY v ORDER BY count(*) DESC, v LIMIT 10`,
		recentRows, likeEscaper.Replace(start)+"%")
	return out
}
