package suggest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/perch/perch/internal/event"
)

func TestCommon(t *testing.T) {
	web := &event.Containment{Runtime: "docker", ID: "aaaaaaaaaaaaaaaa", Image: "web:1", Verified: true}
	web2 := &event.Containment{Runtime: "docker", ID: "bbbbbbbbbbbbbbbb", Image: "web:2", Verified: true}
	db := &event.Containment{Runtime: "docker", ID: "cccccccccccccccc", Image: "db:1", Verified: true}
	fake := &event.Containment{Runtime: "docker", ID: "dddddddddddddddd"}
	in := func(a Alert, c *event.Containment, values ...string) Alert {
		a.Container, a.Containers = c, values
		return a
	}
	base := Alert{Rule: "R1", Comm: "node", Exe: "/opt/app/bin/node", Cmdline: "node server.js --port 80", UID: 1000,
		ParentComm: "make", ParentExe: "/usr/bin/make", Parents: []string{"/usr/bin/make", "make"}}
	with := func(f func(*Alert)) Alert { a := base; f(&a); return a }
	many := []Alert{}
	for i := range 12 {
		many = append(many, with(func(a *Alert) { a.Comm = fmt.Sprint("c", i); a.Exe = fmt.Sprintf("/usr/bin/c%d", i) }))
	}

	for _, c := range []struct {
		what   string
		alerts []Alert
		want   string // rules | comm | exe | cmdline | uid | parent | container
		differ string
		missed int
	}{
		{"two rules, same program", []Alert{base, with(func(a *Alert) { a.Rule = "R2" }), base},
			"R1,R2|node|/opt/app/bin/node|node server.js --port 80|1000|/usr/bin/make|", "", 0},
		{"same folder", []Alert{base, with(func(a *Alert) { a.Comm = "tool"; a.Exe = "/opt/app/tool"; a.Cmdline = "tool --port 80 -v" })},
			"R1||/opt/app/*|--port 80|1000|/usr/bin/make|", "comm", 0},
		{"nothing common: list the programs", []Alert{base, with(func(a *Alert) {
			a.Comm, a.Exe, a.Cmdline, a.UID = "curl", "/usr/bin/curl", "curl x", 0
			a.Parents, a.ParentComm, a.ParentExe = []string{"cron"}, "cron", ""
		})}, "R1||/opt/app/bin/node,/usr/bin/curl||1000,0||", "comm cmdline parent", 0},
		{"same name in unrelated places", []Alert{base, with(func(a *Alert) { a.Exe = "/usr/bin/node" })},
			"R1|node||node server.js --port 80|1000|/usr/bin/make|", "exe", 0},
		{"path of one unknown", []Alert{base, with(func(a *Alert) { a.Exe, a.Comm = "", "x" })},
			"R1|node,x||node server.js --port 80|1000|/usr/bin/make|", "exe", 0},
		{"same image, two tags", []Alert{in(base, web, "web:1", "web"), in(base, web2, "web:2", "web")},
			"R1|node|/opt/app/bin/node|node server.js --port 80|1000|/usr/bin/make|web", "", 0},
		{"two images", []Alert{in(base, web, "web:1", "web"), in(base, db, "db:1", "db")},
			"R1|node|/opt/app/bin/node|node server.js --port 80|1000|/usr/bin/make|web:1,db:1", "", 0},
		{"host and container", []Alert{base, in(base, web, "web:1")},
			"R1|node||node server.js --port 80|1000|make|", "container", 0},
		{"container that cannot be named", []Alert{in(base, fake), in(base, fake)},
			"R1|node||node server.js --port 80|1000|make|", "container", 0},
		{"commas", []Alert{with(func(a *Alert) { a.Comm = "a,b"; a.Cmdline = "x --set=k,2 --long-option" })},
			"R1|a*b|/opt/app/bin/node|2 --long-option|1000|/usr/bin/make|", "", 0},
		{"too many programs", many, "R1|||node server.js --port 80|1000|/usr/bin/make|", "exe comm", 0},
		{"nobody", nil, "||||||", "", 0},
	} {
		got := Common(c.alerts)
		j := func(vs []string) string { return strings.Join(vs, ",") }
		s := strings.Join([]string{j(got.Rules), j(got.Comm), j(got.Exe), j(got.Cmdline), strings.ReplaceAll(strings.Trim(fmt.Sprint(got.UID), "[]"), " ", ","),
			j(got.Parent), j(got.Container)}, "|")
		if s != c.want || strings.Join(got.Differ, " ") != c.differ || got.Missed != c.missed {
			t.Errorf("%s:\n got %s (differ %v, missed %d)\nwant %s (%s)", c.what, s, got.Differ, got.Missed, c.want, c.differ)
		}
	}
}
