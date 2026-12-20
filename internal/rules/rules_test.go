package rules

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/event"
	"github.com/philonitor/philonitor/internal/proc"
)

func compile(t *testing.T, src string) *Rule {
	t.Helper()
	var s Spec
	if err := yaml.Unmarshal([]byte(src), &s); err != nil {
		t.Fatal(err)
	}
	r, err := Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func h(typ event.Type, pid, ppid, uid uint32, comm string) event.Header {
	return event.Header{Type: typ, Time: time.Now(), PID: pid, PPID: ppid, UID: uid, EUID: uid, Comm: comm}
}

// run feeds events through a table+ctx like the engine does and returns
// the findings of r.
func run(r *Rule, evs ...event.Event) []*detect.Finding {
	tbl := proc.NewTable()
	var out []*detect.Finding
	for _, ev := range evs {
		prev, known := tbl.Observe(ev)
		if f := r.OnEvent(&detect.Ctx{Procs: tbl, Prev: prev, PrevKnown: known}, ev); f != nil {
			out = append(out, f)
		}
	}
	return out
}

func exec(pid, ppid, uid uint32, file string, args ...string) *event.Exec {
	return &event.Exec{Header: h(event.TypeExec, pid, ppid, uid, filepath.Base(file)), Filename: file, Args: args}
}

func TestShippedRulesCompile(t *testing.T) {
	if _, err := os.Stat("../../rules"); err != nil {
		t.Skip("rules dir not found")
	}
	set, err := Load([]string{"../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) == 0 {
		t.Fatal("no rules loaded")
	}
}

func TestSelectionsAndCondition(t *testing.T) {
	r := compile(t, `
id: T
event: exec
detection:
  web:
    parent.name: [nginx, httpd]
  shell:
    name|endswith: sh
  allowed:
    cmdline|contains|all: [healthcheck, --quiet]
  condition: web and shell and not allowed
message: "{parent.name} -> {name}: {cmdline}"
`)
	nginx := exec(10, 1, 33, "/usr/sbin/nginx", "nginx")
	if f := run(r, nginx, exec(11, 10, 33, "/bin/sh", "sh", "-c", "id")); len(f) != 1 || f[0].Message != "nginx -> sh: sh -c id" {
		t.Fatalf("expected one finding, got %+v", f)
	}
	if f := run(r, nginx, exec(11, 10, 33, "/bin/sh", "sh", "healthcheck", "--quiet")); len(f) != 0 {
		t.Fatalf("filter should suppress, got %+v", f)
	}
	if f := run(r, nginx, exec(11, 10, 33, "/bin/sh", "sh", "healthcheck")); len(f) != 1 {
		t.Fatalf("|all needs every value, got %+v", f)
	}
}

func TestOfQuantifiersAndListOR(t *testing.T) {
	r := compile(t, `
id: T
event: exec
detection:
  sel_a: {name: a}
  sel_b:
    - {name: b, uid: 0}
    - {name: b2}
  condition: 1 of sel_*
`)
	if len(run(r, exec(1, 0, 5, "/x/a"))) != 1 || len(run(r, exec(1, 0, 5, "/x/b2"))) != 1 {
		t.Fatal("1 of / list-OR failed")
	}
	if len(run(r, exec(1, 0, 5, "/x/b"))) != 0 {
		t.Fatal("b with uid 5 must not match")
	}
}

func TestNumericCidrNocaseExists(t *testing.T) {
	r := compile(t, `
id: T
event: net
detection:
  s:
    dst|cidr: 10.0.0.0/8
    dst_port|gte: 1024
    comm|i: CURL
    cmdline|exists: false
`)
	ev := &event.Net{Header: h(event.TypeNet, 1, 0, 0, "curl"), Dir: event.NetConnect,
		Dst: netip.MustParseAddr("10.1.2.3"), DstPort: 8080}
	if len(run(r, ev)) != 1 {
		t.Fatal("expected match")
	}
	ev.DstPort = 80
	if len(run(r, ev)) != 0 {
		t.Fatal("gte failed")
	}
}

func TestThresholdDistinct(t *testing.T) {
	r := compile(t, `
id: T
event: net
detection:
  s: {dst_port: 22}
threshold: {count: 3, window: 1m, group_by: [pid], distinct: dst}
message: "{count} hosts"
`)
	mk := func(ip string) event.Event {
		return &event.Net{Header: h(event.TypeNet, 7, 0, 0, "x"), Dir: event.NetConnect, Dst: netip.MustParseAddr(ip), DstPort: 22}
	}
	f := run(r, mk("10.0.0.1"), mk("10.0.0.1"), mk("10.0.0.2"), mk("10.0.0.3"), mk("10.0.0.4"))
	if len(f) != 1 || f[0].Message != "3 hosts" {
		t.Fatalf("want one finding at 3 distinct hosts, got %+v", f)
	}
}

func TestCompileErrors(t *testing.T) {
	bad := map[string]string{
		"unknown field":    "id: X\nevent: exec\ndetection:\n  s: {nope: 1}\n",
		"field wrong type": "id: X\nevent: exec\ndetection:\n  s: {dst_port: 1}\n",
		"bad modifier":     "id: X\nevent: exec\ndetection:\n  s: {name|foo: 1}\n",
		"bad condition":    "id: X\nevent: exec\ndetection:\n  s: {name: a}\n  condition: s and (s\n",
		"unknown sel":      "id: X\nevent: exec\ndetection:\n  s: {name: a}\n  condition: t\n",
		"gt non-number":    "id: X\nevent: exec\ndetection:\n  s: {uid|gt: abc}\n",
		"bad event":        "id: X\nevent: foo\ndetection:\n  s: {name: a}\n",
		"bad id":           "id: 1x\nevent: exec\ndetection:\n  s: {name: a}\n",
		"bad syscall":      "id: X\nevent: syscall\nsyscalls: [nope]\ndetection:\n  s: {syscall: nope}\n",
		"bad placeholder":  "id: X\nevent: exec\nmessage: '{path}'\ndetection:\n  s: {name: a}\n",
		"no condition":     "id: X\nevent: exec\ndetection:\n  a: {name: a}\n  b: {name: b}\n",
	}
	for name, src := range bad {
		var s Spec
		if err := yaml.Unmarshal([]byte(src), &s); err != nil {
			continue // a YAML-level error is fine too
		}
		if _, err := Compile(s); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
