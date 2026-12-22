package rules

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"

	"github.com/perch/perch/internal/event"
)

func sigma(t *testing.T, src string) *Rule {
	t.Helper()
	r, err := CompileSigma([]byte(src), SigmaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSigmaProcessCreation(t *testing.T) {
	r := sigma(t, `
title: Curl piped to shell
id: 11111111-2222-3333-4444-555555555555
status: test
level: high
tags: [attack.execution, attack.t1059.004]
logsource: {product: linux, category: process_creation}
detection:
  selection_img:
    Image|endswith: [/curl, /wget]
  selection_cli:
    CommandLine|contains: 'HTTP://'
  filter:
    CommandLine|contains|cased: 'Healthcheck'
  condition: all of selection_* and not filter
`)
	if r.meta.ID != "SIGMA-11111111-2222-3333-4444-555555555555" || r.meta.Severity.String() != "HIGH" ||
		len(r.meta.MITRE) != 1 || r.meta.MITRE[0] != "T1059.004" {
		t.Fatalf("bad meta: %+v", r.meta)
	}
	if len(run(r, exec(5, 1, 1000, "/usr/bin/CURL", "curl", "http://x/a.sh"))) != 1 {
		t.Fatal("matching must be case-insensitive")
	}
	if len(run(r, exec(5, 1, 1000, "/usr/bin/curl", "curl", "http://x/Healthcheck"))) != 0 {
		t.Fatal("cased filter must apply")
	}
	if len(run(r, exec(5, 1, 1000, "/usr/bin/curl", "curl", "http://x/healthcheck"))) != 1 {
		t.Fatal("cased filter must be case-sensitive")
	}
}

func TestSigmaWildcardsKeywordsBase64(t *testing.T) {
	r := sigma(t, `
title: t
logsource: {product: linux, category: process_creation}
detection:
  wild:
    CommandLine: '*/dev/tcp/*'
  kw:
    - 'nohup'
  b64:
    CommandLine|base64offset|contains: 'bash -i'
  condition: 1 of them
`)
	for _, args := range [][]string{
		{"bash", "-c", "exec 3<>/dev/TCP/1.2.3.4/80"},
		{"nohup", "./x"},
		{"sh", "-c", "echo " + base64.StdEncoding.EncodeToString([]byte("xx bash -i >& /dev/null")) + " | base64 -d"},
	} {
		if len(run(r, exec(5, 1, 1000, "/bin/"+args[0], args...))) != 1 {
			t.Errorf("no match for %q", args)
		}
	}
	if len(run(r, exec(5, 1, 1000, "/bin/ls", "ls", "/dev/tcpx"))) != 0 {
		t.Error("wildcard must be anchored")
	}
}

func TestSigmaFileAndNetwork(t *testing.T) {
	r := sigma(t, `
title: cron write
logsource: {product: linux, category: file_event}
detection:
  selection:
    TargetFilename|startswith: /etc/cron.d/
  condition: selection
`)
	if len(r.paths) != 1 || r.paths[0].Prefix != "/etc/cron.d/" || !r.paths[0].WriteOnly {
		t.Fatalf("path requirement not derived: %+v", r.paths)
	}
	f := func(flags int32) *event.File {
		return &event.File{Header: h(event.TypeFile, 3, 1, 0, "vi"), Op: "open", Path: "/etc/cron.d/job", Flags: flags}
	}
	if len(run(r, f(0))) != 0 || len(run(r, f(1))) != 1 {
		t.Fatal("file_event must only match modifications")
	}

	n := sigma(t, `
title: c2 port
logsource: {product: linux, category: network_connection}
detection:
  selection:
    Initiated: 'true'
    DestinationPort: 4444
    DestinationIp|cidr: 10.0.0.0/8
  condition: selection
`)
	ev := &event.Net{Header: h(event.TypeNet, 3, 1, 0, "x"), Dir: event.NetConnect, Dst: netip.MustParseAddr("10.9.9.9"), DstPort: 4444}
	if len(run(n, ev)) != 1 {
		t.Fatal("network rule must match")
	}
	ev.Dir = event.NetAccept
	if len(run(n, ev)) != 0 {
		t.Fatal("Initiated must be false for accept")
	}
}

func TestSigmaAuditd(t *testing.T) {
	r := sigma(t, `
title: auditd execve
logsource: {product: linux, service: auditd}
detection:
  selection:
    type: EXECVE
    a0: chattr
    a1|startswith: '-i'
  condition: selection
`)
	if r.kind != "exec" {
		t.Fatalf("kind %s", r.kind)
	}
	if len(run(r, exec(5, 1, 0, "/usr/bin/chattr", "chattr", "-i", "/etc/passwd"))) != 1 {
		t.Fatal("auditd EXECVE a0/a1 must map to argv")
	}
}

func TestSigmaSkips(t *testing.T) {
	for name, src := range map[string]string{
		"windows":     "title: t\nlogsource: {product: windows, category: process_creation}\ndetection: {s: {Image: x}, condition: s}\n",
		"field":       "title: t\nlogsource: {product: linux, category: process_creation}\ndetection: {s: {LogonGuid: 1}, condition: s}\n",
		"aggregation": "title: t\nlogsource: {product: linux, category: process_creation}\ndetection: {s: {Image: x}, condition: s | count() > 5}\n",
		"deprecated":  "title: t\nstatus: deprecated\nlogsource: {product: linux, category: process_creation}\ndetection: {s: {Image: x}, condition: s}\n",
	} {
		if _, err := CompileSigma([]byte(src), SigmaOptions{}); err == nil {
			t.Errorf("%s: expected a skip", name)
		}
	}
}

func TestSigmaTagCorrections(t *testing.T) {
	const src = `
title: Use Of Hidden Paths Or Files
id: 9e1bef8d-0fff-46f6-8465-9aa54e128c1e
level: low
tags: [%s]
logsource: {product: linux, category: process_creation}
detection:
  a: {CommandLine|contains: x}
  condition: a
`
	for tags, want := range map[string]string{
		"attack.persistence, attack.stealth, attack.t1574.001": "[attack.stealth attack.t1564.001] [T1564.001]",
		// Corrected by its author: left alone.
		"attack.persistence, attack.t1564.001": "[attack.persistence attack.t1564.001] [T1564.001]",
	} {
		r := sigma(t, fmt.Sprintf(src, tags))
		if got := fmt.Sprint(r.Tags, " ", r.meta.MITRE); got != want {
			t.Errorf("%s: got %s, want %s", tags, got, want)
		}
	}
}
