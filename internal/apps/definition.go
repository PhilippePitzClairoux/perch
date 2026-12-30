// Package apps finds the applications that wait for others at a socket on this
// computer, from where they can be reached, and the folders they run from. What it knows about an application
// is in YAML files, see definitions/ and docs/reference.md.
package apps

import (
	"bytes"
	"cmp"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed definitions/*.yml
var shipped embed.FS

// Kinds of applications.
const (
	KindWeb     = "web"     // runs or serves the code in its folders
	KindService = "service" // anything else: its folders do not matter
	KindAsk     = "ask"     // could be either, such as a Python program
)

// Definition describes how to recognise an application and find its folders.
type Definition struct {
	ID    string `yaml:"id"`
	Name  string `yaml:"name"`
	Kind  string `yaml:"kind"`
	Match struct {
		// Program lists file names of the program; * and ? are wildcards.
		Program []string `yaml:"program"`
		// Command is a regular expression for the command line.
		Command string `yaml:"command"`
	} `yaml:"match"`
	Folders []Source `yaml:"folders"`

	command *regexp.Regexp
}

// Source says where an application names a folder. Exactly one of Config, Arg,
// Path, Script, WorkingDir and ProgramDir is set.
type Source struct {
	// Config lists configuration files, with wildcards. Find is a regular
	// expression whose first group is a folder.
	Config []string `yaml:"config"`
	Find   string   `yaml:"find"`
	// Arg is a regular expression for the command line, like Find.
	Arg        string   `yaml:"arg"`
	Path       []string `yaml:"path"`        // fixed folders
	Script     bool     `yaml:"script"`      // the folder of the script it runs
	WorkingDir bool     `yaml:"working_dir"` // the folder it was started in
	ProgramDir bool     `yaml:"program_dir"` // the folder of the program itself

	re *regexp.Regexp
}

func (d *Definition) compile() error {
	if d.ID == "" || d.Name == "" {
		return errors.New("id and name are needed")
	}
	if !slices.Contains([]string{KindWeb, KindService, KindAsk}, d.Kind) {
		return fmt.Errorf("kind %q is not one of web, service and ask", d.Kind)
	}
	if len(d.Match.Program) == 0 && d.Match.Command == "" {
		return errors.New("match needs program or command")
	}
	for _, p := range d.Match.Program {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("program %q: %w", p, err)
		}
	}
	var err error
	if d.Match.Command != "" {
		if d.command, err = regexp.Compile(d.Match.Command); err != nil {
			return fmt.Errorf("command: %w", err)
		}
	}
	for i := range d.Folders {
		s := &d.Folders[i]
		n := 0
		for _, set := range []bool{len(s.Config) > 0, s.Arg != "", len(s.Path) > 0, s.Script, s.WorkingDir, s.ProgramDir} {
			if set {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("folder source %d needs exactly one of config, arg, path, script, working_dir and program_dir", i+1)
		}
		if (s.Find != "") != (len(s.Config) > 0) {
			return fmt.Errorf("folder source %d: config and find belong together", i+1)
		}
		for _, p := range slices.Concat(s.Config, s.Path) {
			if _, err := path.Match(p, ""); err != nil || !path.IsAbs(p) {
				return fmt.Errorf("folder source %d: %q is not an absolute path", i+1, p)
			}
		}
		if expr := s.Find + s.Arg; expr != "" {
			if s.re, err = regexp.Compile(expr); err != nil {
				return fmt.Errorf("folder source %d: %w", i+1, err)
			}
			if s.re.NumSubexp() < 1 {
				return fmt.Errorf("folder source %d: the expression needs a group (…) around the folder", i+1)
			}
		}
	}
	return nil
}

func (d *Definition) matches(program, command string) bool {
	if d.command != nil && !d.command.MatchString(command) {
		return false
	}
	return len(d.Match.Program) == 0 || slices.ContainsFunc(d.Match.Program, func(p string) bool {
		ok, _ := path.Match(p, program)
		return ok
	})
}

// Load returns the shipped definitions and those in the YAML files of dir. One
// of the user takes the place of a shipped one with the same id. A file that
// does not exist or has an error does not keep the others from being used.
func Load(dir string) ([]*Definition, error) {
	own, err := loadFS(os.DirFS(dir), "*.y*ml")
	if dir == "" {
		own, err = nil, nil
	}
	ours, shippedErr := loadFS(shipped, "definitions/*.yml")
	for _, d := range ours {
		if !slices.ContainsFunc(own, func(o *Definition) bool { return o.ID == d.ID }) {
			own = append(own, d)
		}
	}
	// "python that runs gunicorn" says more than "python".
	slices.SortStableFunc(own, func(a, b *Definition) int { return cmp.Compare(rank(a), rank(b)) })
	return own, errors.Join(err, shippedErr)
}

func rank(d *Definition) int {
	switch {
	case d.Kind == KindAsk:
		return 2
	case d.command == nil:
		return 1
	}
	return 0
}

func loadFS(fsys fs.FS, pattern string) ([]*Definition, error) {
	files, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, err
	}
	var out []*Definition
	var errs []error
	for _, name := range files {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ds, err := parse(b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(name), err))
		}
		for _, d := range ds {
			if slices.ContainsFunc(out, func(o *Definition) bool { return o.ID == d.ID }) {
				errs = append(errs, fmt.Errorf("%s: id %s is used twice", filepath.Base(name), d.ID))
				continue
			}
			out = append(out, d)
		}
	}
	return out, errors.Join(errs...)
}

// parse reads the definitions of a file, which are separated by "---".
func parse(b []byte) ([]*Definition, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var out []*Definition
	var errs []error
	for {
		d := &Definition{}
		if err := dec.Decode(d); errors.Is(err, io.EOF) {
			return out, errors.Join(errs...)
		} else if err != nil {
			return out, errors.Join(append(errs, err)...)
		}
		if err := d.compile(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cmp.Or(d.ID, "definition without id"), err))
			continue
		}
		out = append(out, d)
	}
}

// dependencies are folders of code that others wrote. They hold very many files
// and change as a whole with every update.
var dependencies = []string{"node_modules", "venv", ".venv", ".git"}

// InDependencies reports whether path is in a folder of dependencies.
func InDependencies(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if slices.Contains(dependencies, part) {
			return true
		}
	}
	return false
}

var systemFolders = []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/proc", "/sys", "/dev", "/run", "/boot", "/usr"}

// TooBroad reports whether a folder holds far more than one application, so
// that it is never watched as a whole.
func TooBroad(dir string) bool {
	parts := strings.Split(strings.Trim(path.Clean(dir), "/"), "/")
	switch parts[0] {
	case "", "home":
		return len(parts) <= 2
	case "root", "srv", "opt", "mnt", "media", "tmp", "snap":
		return len(parts) == 1
	case "var":
		return len(parts) == 1 || len(parts) == 2 && parts[1] != "www"
	case "usr":
		if len(parts) < 3 {
			return true
		}
		switch parts[1] {
		case "share", "src":
			return false
		case "local":
			return slices.Contains([]string{"bin", "sbin", "lib", "lib64", "etc", "include", "share"}, parts[2])
		}
		return true
	}
	return slices.Contains(systemFolders, "/"+parts[0])
}
