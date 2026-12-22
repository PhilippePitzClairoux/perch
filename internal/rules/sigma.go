package rules

// Import of Sigma rules (https://github.com/SigmaHQ/sigma).
//
// Supported log sources (product: linux):
//
//	category process_creation     -> exec events
//	category network_connection   -> net events
//	category file_event/file_create/file_change -> file events (modifications)
//	category file_delete / file_rename          -> file events (unlink / rename)
//	category file_access                        -> file events (any access)
//	service auditd, type EXECVE / PATH / SYSCALL -> exec / file / syscall events
//
// Sigma matching is case-insensitive unless |cased is given; values may use
// the * and ? wildcards. Rules perch cannot evaluate (unknown fields,
// aggregations, other log sources) are skipped with a reason instead of
// failing the load, so a whole Sigma repository can be pointed at.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/syscalls"
)

// SigmaOptions control which Sigma rules are imported.
type SigmaOptions struct {
	// AllStatuses also imports deprecated and unsupported rules.
	AllStatuses bool
	// MinSeverity skips rules below this level.
	MinSeverity detect.Severity
}

type sigmaSpec struct {
	Title       string   `yaml:"title"`
	ID          string   `yaml:"id"`
	Status      string   `yaml:"status"`
	Description string   `yaml:"description"`
	Level       string   `yaml:"level"`
	Tags        []string `yaml:"tags"`
	Logsource   struct {
		Product  string `yaml:"product"`
		Category string `yaml:"category"`
		Service  string `yaml:"service"`
	} `yaml:"logsource"`
	Detection yaml.Node `yaml:"detection"`
}

// Field names per log source.
var (
	sigmaProcFields = map[string]string{
		"Image": "exe", "CommandLine": "cmdline", "ParentImage": "parent.exe",
		"ParentCommandLine": "parent.cmdline", "User": "user", "CurrentDirectory": "cwd",
		"ProcessId": "pid", "ParentProcessId": "ppid", "ParentUser": "parent.user",
	}
	sigmaNetFields = map[string]string{
		"Image": "exe", "CommandLine": "cmdline", "User": "user",
		"DestinationIp": "dst", "DestinationPort": "dst_port", "SourceIp": "src", "SourcePort": "src_port",
		"Initiated": "initiated", "Protocol": "protocol", "ProcessId": "pid",
	}
	sigmaFileFields = map[string]string{
		"TargetFilename": "path", "SourceFilename": "path", "Image": "exe", "User": "user",
		"CommandLine": "cmdline", "ProcessId": "pid",
	}
	auditdFields = map[string]map[string]string{
		"exec": {"type": "event", "exe": "exe", "comm": "comm", "uid": "uid", "euid": "euid",
			"a0": "argv0", "a1": "argv1", "a2": "argv2", "a3": "argv3", "a4": "argv4",
			"a5": "argv5", "a6": "argv6", "a7": "argv7", "a8": "argv8", "a9": "argv9"},
		"file":    {"type": "event", "name": "path", "exe": "exe", "comm": "comm", "uid": "uid", "euid": "euid"},
		"syscall": {"type": "event", "SYSCALL": "syscall", "exe": "exe", "comm": "comm", "uid": "uid", "euid": "euid"},
	}
	auditdTypes = map[string]string{"EXECVE": "exec", "PATH": "file", "SYSCALL": "syscall"}
)

// LoadSigma imports Sigma rules from files and directories. Only I/O errors
// fail; rules that cannot be imported are listed in Set.Skipped.
func LoadSigma(paths []string, opts SigmaOptions) (*Set, error) {
	files, err := ruleFiles(paths)
	if err != nil {
		return nil, err
	}
	set := &Set{}
	ids := map[string]bool{}
	for _, f := range files {
		docs, err := readSigmaFile(f)
		if err != nil {
			set.Skipped = append(set.Skipped, Skip{File: f, Reason: err.Error()})
			continue
		}
		for _, s := range docs {
			r, err := compileSigma(s, opts)
			if err != nil {
				set.Skipped = append(set.Skipped, Skip{File: f, Title: s.Title, Reason: err.Error(), ByDesign: isOutOfScope(err)})
				continue
			}
			key := strings.ToUpper(r.meta.ID)
			if ids[key] {
				set.Skipped = append(set.Skipped, Skip{File: f, Title: s.Title, Reason: "duplicate id " + r.meta.ID})
				continue
			}
			ids[key] = true
			r.File = f
			set.Rules = append(set.Rules, r)
		}
	}
	set.summarize()
	return set, nil
}

func readSigmaFile(path string) ([]sigmaSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	var out []sigmaSpec
	for {
		var s sigmaSpec
		err := dec.Decode(&s)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("yaml: %w", err)
		}
		if s.Detection.Kind != 0 {
			out = append(out, s)
		}
	}
}

// CompileSigma compiles one Sigma rule document.
func CompileSigma(src []byte, opts SigmaOptions) (*Rule, error) {
	var s sigmaSpec
	if err := yaml.Unmarshal(src, &s); err != nil {
		return nil, err
	}
	return compileSigma(s, opts)
}

var sigmaLevels = map[string]detect.Severity{
	"informational": detect.SevInfo, "low": detect.SevLow, "medium": detect.SevMedium,
	"high": detect.SevHigh, "critical": detect.SevCritical,
}

var attackTag = regexp.MustCompile(`^attack\.(t\d{4}(\.\d{3})?)$`)

func compileSigma(s sigmaSpec, opts SigmaOptions) (*Rule, error) {
	if !opts.AllStatuses && (s.Status == "deprecated" || s.Status == "unsupported") {
		return nil, scopeErrorf("status %s", s.Status)
	}
	ls := s.Logsource
	if ls.Product != "linux" {
		return nil, scopeErrorf("product %q is not linux", ls.Product)
	}

	sev := detect.SevMedium
	if s.Level != "" {
		var ok bool
		if sev, ok = sigmaLevels[s.Level]; !ok {
			return nil, fmt.Errorf("unknown level %q", s.Level)
		}
	}
	if sev < opts.MinSeverity {
		return nil, scopeErrorf("level %s below minimum", s.Level)
	}

	d := &s.Detection
	if d.Kind != yaml.MappingNode {
		return nil, errors.New("detection is not a mapping")
	}

	var (
		kind     string
		fields   map[string]string
		implicit *fieldMatcher // extra condition implied by the log source
		keyword  string        // field that bare keywords search
		paths    = pathMode(0)
	)
	switch {
	case ls.Category == "process_creation":
		kind, fields, keyword = "exec", sigmaProcFields, "cmdline"
	case ls.Category == "network_connection":
		kind, fields, keyword = "net", sigmaNetFields, "cmdline"
	case ls.Category == "file_event" || ls.Category == "file_create" || ls.Category == "file_change":
		kind, fields, keyword, paths = "file", sigmaFileFields, "path", pathWrite
		implicit = &fieldMatcher{field: "write", op: "eq", values: []value{{str: "true", b: true, isB: true}}}
	case ls.Category == "file_delete":
		kind, fields, keyword, paths = "file", sigmaFileFields, "path", pathWrite
		implicit = &fieldMatcher{field: "op", op: "eq", values: []value{{str: "unlink"}}}
	case ls.Category == "file_rename":
		kind, fields, keyword, paths = "file", sigmaFileFields, "path", pathWrite
		implicit = &fieldMatcher{field: "op", op: "eq", values: []value{{str: "rename"}}}
	case ls.Category == "file_access":
		kind, fields, keyword, paths = "file", sigmaFileFields, "path", pathAny
	case ls.Service == "auditd":
		var err error
		if kind, err = auditdKind(d); err != nil {
			return nil, err
		}
		fields, keyword = auditdFields[kind], map[string]string{"exec": "cmdline", "file": "path", "syscall": "str"}[kind]
		if kind == "file" {
			paths = pathAny
		}
	default:
		switch {
		case ls.Category != "":
			return nil, scopeErrorf("log source category %s is not observable", ls.Category)
		case ls.Service != "":
			return nil, scopeErrorf("log source service %s is not observable", ls.Service)
		}
		return nil, scopeErrorf("log source without category or service (log keyword search)")
	}

	id := s.ID
	if id == "" {
		id = slug(s.Title)
	}
	r := &Rule{
		meta: detect.Meta{
			ID: "SIGMA-" + id, Name: s.Title, Severity: sev, Description: s.Description,
		},
		kind:    kind,
		typ:     eventTypes[kind],
		message: map[string]string{"exec": "{name}: {cmdline}", "net": "{name} -> {dst}:{dst_port}", "file": "{name} {op} {path}", "syscall": "{name} called {syscall}"}[kind],
		Format:  "sigma",
		Tags:    s.Tags,
	}
	if !idRe.MatchString(r.meta.ID) {
		r.meta.ID = "SIGMA-" + slug(s.Title)
	}
	if r.meta.Name == "" {
		r.meta.Name = r.meta.ID
	}
	for _, t := range s.Tags {
		if m := attackTag.FindStringSubmatch(strings.ToLower(t)); m != nil {
			r.meta.MITRE = append(r.meta.MITRE, strings.ToUpper(m[1]))
		}
	}

	c := &sigmaCompiler{kind: kind, fields: fields, keyword: keyword, paths: paths, r: r}
	var condSrc []string
	var names []string
	for i := 0; i+1 < len(d.Content); i += 2 {
		k, v := d.Content[i], d.Content[i+1]
		switch k.Value {
		case "condition":
			switch v.Kind {
			case yaml.ScalarNode:
				condSrc = []string{v.Value}
			case yaml.SequenceNode:
				for _, x := range v.Content {
					condSrc = append(condSrc, x.Value)
				}
			}
			continue
		case "timeframe":
			continue
		}
		sel, err := c.selection(v)
		if err != nil {
			return nil, fmt.Errorf("selection %q: %w", k.Value, err)
		}
		r.selections = append(r.selections, sel)
		names = append(names, k.Value)
	}
	if len(names) == 0 {
		return nil, errors.New("no selections")
	}
	if len(names) >= maxSelections {
		return nil, fmt.Errorf("more than %d selections", maxSelections-1)
	}
	if len(condSrc) == 0 {
		return nil, errors.New("no condition")
	}
	for i, cs := range condSrc {
		if strings.Contains(cs, "|") {
			return nil, errors.New("aggregation conditions are not supported")
		}
		condSrc[i] = "(" + cs + ")"
	}
	cond, err := parseCondition(strings.Join(condSrc, " or "), names)
	if err != nil {
		return nil, err
	}
	if implicit != nil {
		r.selections = append(r.selections, selection{{implicit}})
		cond = condAnd{condRef(len(r.selections) - 1), cond}
	}
	r.cond = cond
	return r, nil
}

// auditdKind picks the event kind from the record types a rule matches.
func auditdKind(d *yaml.Node) (string, error) {
	kinds := map[string]bool{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Value == "type" {
					vals := []*yaml.Node{v}
					if v.Kind == yaml.SequenceNode {
						vals = v.Content
					}
					for _, x := range vals {
						if kd, ok := auditdTypes[strings.ToUpper(x.Value)]; ok {
							kinds[kd] = true
						} else {
							kinds["?"+x.Value] = true
						}
					}
					continue
				}
				walk(v)
			}
		case yaml.SequenceNode:
			for _, x := range n.Content {
				walk(x)
			}
		}
	}
	walk(d)
	if len(kinds) != 1 {
		if len(kinds) == 0 {
			return "", errors.New("auditd rule without a record type")
		}
		return "", fmt.Errorf("auditd record types %v not supported together", slices.Sorted(mapsKeys(kinds)))
	}
	for k := range kinds {
		if strings.HasPrefix(k, "?") {
			return "", scopeErrorf("auditd record type %s is not observable", k[1:])
		}
		return k, nil
	}
	return "", nil
}

func mapsKeys(m map[string]bool) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// hotSyscalls are never emitted as individual events: every call would
// cross into userspace. exec and file events cover what rules need of them.
var hotSyscalls = map[string]bool{
	"read": true, "write": true, "open": true, "openat": true, "openat2": true, "close": true,
	"stat": true, "fstat": true, "lstat": true, "newfstatat": true, "statx": true, "mmap": true,
	"mprotect": true, "munmap": true, "brk": true, "futex": true, "poll": true, "ppoll": true,
	"epoll_wait": true, "epoll_pwait": true, "select": true, "pselect6": true, "recvfrom": true,
	"sendto": true, "recvmsg": true, "sendmsg": true, "ioctl": true, "lseek": true, "getpid": true,
	"gettid": true, "clock_gettime": true, "nanosleep": true, "clock_nanosleep": true,
	"rt_sigaction": true, "rt_sigprocmask": true, "rt_sigreturn": true, "access": true,
	"faccessat": true, "faccessat2": true, "getdents64": true, "readlink": true, "readlinkat": true,
	"execve": true, "execveat": true, "clone": true, "clone3": true, "fork": true, "vfork": true,
	"wait4": true, "exit": true, "exit_group": true, "fcntl": true, "dup": true, "dup2": true, "dup3": true,
	"pread64": true, "pwrite64": true, "readv": true, "writev": true, "getrandom": true,
}

type pathMode int

const (
	pathWrite pathMode = iota + 1
	pathAny
)

type sigmaCompiler struct {
	kind    string
	fields  map[string]string
	keyword string
	paths   pathMode
	r       *Rule
}

func (c *sigmaCompiler) selection(n *yaml.Node) (selection, error) {
	switch n.Kind {
	case yaml.MappingNode:
		g, err := c.group(n)
		if err != nil {
			return nil, err
		}
		return selection{g}, nil
	case yaml.SequenceNode:
		// A list of mappings is an OR of groups; a list of strings is a
		// keyword search.
		if len(n.Content) > 0 && n.Content[0].Kind == yaml.ScalarNode {
			m, err := c.matcher(c.keyword, []string{"contains"}, n)
			if err != nil {
				return nil, err
			}
			return selection{{m}}, nil
		}
		var sel selection
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				return nil, errors.New("mixed list in selection")
			}
			g, err := c.group(item)
			if err != nil {
				return nil, err
			}
			sel = append(sel, g)
		}
		if len(sel) == 0 {
			return nil, errors.New("empty selection")
		}
		return sel, nil
	case yaml.ScalarNode:
		m, err := c.matcher(c.keyword, []string{"contains"}, n)
		if err != nil {
			return nil, err
		}
		return selection{{m}}, nil
	}
	return nil, errors.New("unsupported selection")
}

func (c *sigmaCompiler) group(n *yaml.Node) ([]*fieldMatcher, error) {
	var g []*fieldMatcher
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		parts := strings.Split(k.Value, "|")
		field := c.keyword
		if parts[0] != "" {
			f, ok := c.fields[parts[0]]
			if !ok {
				return nil, fmt.Errorf("field %q is not observable", parts[0])
			}
			field = f
		}
		m, err := c.matcher(field, parts[1:], v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k.Value, err)
		}
		g = append(g, m)
	}
	if len(g) == 0 {
		return nil, errors.New("empty selection")
	}
	return g, nil
}

func (c *sigmaCompiler) matcher(field string, mods []string, vn *yaml.Node) (*fieldMatcher, error) {
	m := &fieldMatcher{field: field, op: "eq", nocase: true}
	var transforms []string
	var reFlags string
	for _, mod := range mods {
		switch mod {
		case "contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte", "exists":
			m.op = mod
		case "all":
			m.all = true
		case "cased":
			m.nocase = false
		case "base64", "base64offset", "windash":
			transforms = append(transforms, mod)
		case "i", "m", "s":
			reFlags += mod
		default:
			return nil, fmt.Errorf("modifier %q is not supported", mod)
		}
	}
	if m.op == "re" {
		m.nocase = false
	}

	raws := []*yaml.Node{vn}
	if vn.Kind == yaml.SequenceNode {
		raws = vn.Content
	}
	for _, rn := range raws {
		if rn.Kind != yaml.ScalarNode {
			return nil, errors.New("value must be a scalar or a list of scalars")
		}
		vals, err := c.values(m, rn, transforms, reFlags)
		if err != nil {
			return nil, err
		}
		m.values = append(m.values, vals...)
	}
	if len(m.values) == 0 {
		return nil, errors.New("no values")
	}
	return m, nil
}

func (c *sigmaCompiler) values(m *fieldMatcher, n *yaml.Node, transforms []string, reFlags string) ([]value, error) {
	if n.Tag == "!!null" {
		if m.op != "eq" {
			return nil, errors.New("null with a modifier")
		}
		return []value{{null: true}}, nil
	}
	raw := n.Value

	// auditd: "type" selects the record and is translated to the event kind.
	if m.field == "event" {
		return []value{{str: c.kind}}, nil
	}
	// Syscalls matched by name must be emitted by the kernel.
	if m.field == "syscall" {
		if hotSyscalls[raw] {
			return nil, fmt.Errorf("syscall %s is too frequent to watch (use exec/file events)", raw)
		}
		if _, ok := syscalls.Number(raw); ok && !slices.Contains(c.r.syscalls, raw) {
			c.r.syscalls = append(c.r.syscalls, raw)
		}
	}

	switch m.op {
	case "re":
		expr := raw
		if reFlags != "" {
			expr = "(?" + reFlags + ")" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, err
		}
		return []value{{str: raw, re: re}}, nil
	case "cidr":
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, err
		}
		return []value{{str: raw, pfx: p.Masked()}}, nil
	case "gt", "gte", "lt", "lte":
		num, err := strconv.ParseInt(raw, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("%s needs a number", m.op)
		}
		return []value{{str: raw, num: num, isNum: true}}, nil
	case "exists":
		return []value{{b: raw == "true", isB: true}}, nil
	}

	strs := []string{raw}
	for _, t := range transforms {
		var next []string
		for _, s := range strs {
			switch t {
			case "base64":
				next = append(next, base64.StdEncoding.EncodeToString([]byte(unescapeSigma(s))))
			case "base64offset":
				next = append(next, base64Offsets(unescapeSigma(s))...)
			case "windash":
				next = append(next, windash(s)...)
			}
		}
		strs = next
	}

	var out []value
	for _, s := range strs {
		v := value{str: s}
		if i, err := strconv.ParseInt(s, 0, 64); err == nil {
			v.num, v.isNum = i, true
		}
		if n.Tag == "!!bool" || s == "true" || s == "false" {
			v.b, v.isB = strings.EqualFold(s, "true"), true
		}
		if hasWildcard(s) {
			v.glob = globRegexp(s, m.op, m.nocase)
		} else {
			v.str = unescapeSigma(s)
			if m.nocase {
				v.str = strings.ToLower(v.str)
			}
		}
		c.addPath(m, s)
		out = append(out, v)
	}
	return out, nil
}

// addPath derives the kernel-side path prefixes a file rule needs from
// absolute exact / startswith values.
func (c *sigmaCompiler) addPath(m *fieldMatcher, s string) {
	if c.paths == 0 || m.field != "path" || (m.op != "eq" && m.op != "startswith") {
		return
	}
	lit := s
	if i := strings.IndexAny(s, "*?"); i >= 0 {
		lit = s[:i]
	}
	lit = unescapeSigma(lit)
	// At least "/dir/x", so that a prefix such as "/etc/" never floods.
	if dir, rest, ok := strings.Cut(strings.TrimPrefix(lit, "/"), "/"); !strings.HasPrefix(lit, "/") || !ok || dir == "" || rest == "" {
		return
	}
	if len(lit) >= 256 {
		return
	}
	p := PathSpec{Prefix: lit, WriteOnly: c.paths == pathWrite}
	if !slices.Contains(c.r.paths, p) {
		c.r.paths = append(c.r.paths, p)
	}
}

func hasWildcard(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '*', '?':
			return true
		}
	}
	return false
}

func unescapeSigma(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// globRegexp turns a Sigma wildcard value into a regexp for op.
func globRegexp(s, op string, nocase bool) *regexp.Regexp {
	var b strings.Builder
	if nocase {
		b.WriteString("(?is)")
	} else {
		b.WriteString("(?s)")
	}
	if op == "eq" || op == "startswith" {
		b.WriteByte('^')
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteString(regexp.QuoteMeta(string(s[i])))
			} else {
				b.WriteString(`\\`)
			}
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if op == "eq" || op == "endswith" {
		b.WriteByte('$')
	}
	return regexp.MustCompile(b.String())
}

// base64Offsets returns the three encodings of s at each byte alignment,
// trimmed to the characters that do not depend on surrounding data (the
// Sigma base64offset modifier).
func base64Offsets(s string) []string {
	start := []int{0, 2, 3}
	endTrim := []int{0, 3, 2}
	var out []string
	for i := range 3 {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + s))
		end := len(enc) - endTrim[(len(s)+i)%3]
		if start[i] < end {
			out = append(out, enc[start[i]:end])
		}
	}
	return out
}

// windash returns s with command line flags spelled with each dash-like
// character Sigma's windash modifier covers.
func windash(s string) []string {
	if !strings.HasPrefix(s, "-") && !strings.Contains(s, " -") {
		return []string{s}
	}
	var out []string
	for _, d := range []string{"-", "/", "–", "—", "―"} {
		v := s
		if strings.HasPrefix(v, "-") {
			v = d + v[1:]
		}
		out = append(out, strings.ReplaceAll(v, " -", " "+d))
	}
	return out
}

var nonID = regexp.MustCompile(`[^A-Za-z0-9]+`)

func slug(s string) string {
	s = strings.Trim(nonID.ReplaceAllString(s, "_"), "_")
	if s == "" {
		return "UNTITLED"
	}
	return strings.ToUpper(s)
}
