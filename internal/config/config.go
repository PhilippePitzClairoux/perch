// Package config reads and edits perch's configuration file: a YAML mapping
// from flag names (without the dash) to values.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultPath is where perch looks for its configuration.
const DefaultPath = "/etc/perch/perch.yml"

const maxSize = 1 << 20

// Kind is the type of a setting.
type Kind string

const (
	Bool   Kind = "bool"
	Number Kind = "number"
	String Kind = "string"
	List   Kind = "list" // comma separated in flag form, a sequence in YAML
)

// Doc is a configuration file. Edits keep its comments and order.
type Doc struct {
	root yaml.Node // the document node
}

// Load reads a file. Whoever can write it controls a root process, so a file
// that others can write is refused.
func Load(path string) (*Doc, []byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, nil, fmt.Errorf("%s can be changed by other users (mode %04o); run: chmod go-w %s", path, st.Mode().Perm(), path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxSize {
		return nil, nil, fmt.Errorf("%s is too large", path)
	}
	d, err := Parse(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return d, b, nil
}

// Parse reads a configuration.
func Parse(b []byte) (*Doc, error) {
	d := &Doc{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&d.root); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if d.root.Kind == 0 { // empty, or only comments
		d.root = yaml.Node{Kind: yaml.DocumentNode, HeadComment: strings.TrimSpace(string(b)),
			Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if m := d.root.Content[0]; m.Kind == yaml.ScalarNode && m.Tag == "!!null" {
		*m = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected a single YAML document")
	}
	if _, err := d.Values(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Doc) mapping() *yaml.Node { return d.root.Content[0] }

// Values returns the settings in the form flags take. Settings without a
// value are left out.
func (d *Doc) Values() (map[string]string, error) {
	m := d.mapping()
	if m.Kind != yaml.MappingNode {
		return nil, errors.New("expected lines of the form \"setting: value\"")
	}
	out := map[string]string{}
	seen := map[string]bool{}
	for i := 0; i < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if seen[k.Value] {
			return nil, fmt.Errorf("line %d: %s is set twice", k.Line, k.Value)
		}
		seen[k.Value] = true
		switch {
		case v.Kind == yaml.ScalarNode && v.Tag == "!!null":
		case v.Kind == yaml.ScalarNode:
			out[k.Value] = v.Value
		case v.Kind == yaml.SequenceNode:
			var items []string
			for _, it := range v.Content {
				if it.Kind != yaml.ScalarNode || strings.Contains(it.Value, ",") {
					return nil, fmt.Errorf("line %d: %s: list items must be plain values without commas", it.Line, k.Value)
				}
				items = append(items, it.Value)
			}
			out[k.Value] = strings.Join(items, ",")
		default:
			return nil, fmt.Errorf("line %d: %s: expected a value or a list", v.Line, k.Value)
		}
	}
	return out, nil
}

// Set changes or adds a setting.
func (d *Doc) Set(name, value string, kind Kind) {
	m := d.mapping()
	var n *yaml.Node
	for i := 0; i < len(m.Content); i += 2 {
		if m.Content[i].Value == name {
			n = m.Content[i+1]
		}
	}
	if n == nil {
		n = &yaml.Node{}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, n)
	}
	*n = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value,
		HeadComment: n.HeadComment, LineComment: n.LineComment, FootComment: n.FootComment}
	switch kind {
	case Bool:
		n.Tag = "!!bool"
	case Number:
		n.Tag = "" // resolved from the value
	case List:
		n.Kind, n.Tag, n.Value = yaml.SequenceNode, "!!seq", ""
		for _, it := range SplitList(value) {
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: it})
		}
		if len(n.Content) == 0 {
			n.Style = yaml.FlowStyle // []
		}
	}
}

// Delete removes a setting, which returns it to its default.
func (d *Doc) Delete(name string) {
	m := d.mapping()
	for i := 0; i < len(m.Content); i += 2 {
		if m.Content[i].Value == name {
			m.Content = slices.Delete(m.Content, i, i+2)
			return
		}
	}
}

// Bytes renders the file.
func (d *Doc) Bytes() ([]byte, error) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if err := e.Encode(&d.root); err != nil {
		return nil, err
	}
	// The encoder drops blank lines. Put one before each section comment.
	var out []string
	for line := range strings.Lines(b.String()) {
		if n := len(out); strings.HasPrefix(line, "#") && n > 0 && out[n-1] != "\n" && !strings.HasPrefix(out[n-1], "#") {
			out = append(out, "\n")
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "")), nil
}

// SplitList splits a comma separated list, dropping empty items.
func SplitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// Write replaces the file in one step, readable by its owner only.
func Write(path string, b []byte) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".perch-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
