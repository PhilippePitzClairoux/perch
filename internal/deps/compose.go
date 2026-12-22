package deps

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Docker-Compose discovery (passive, no build). perch finds compose files, reads
// the images each service references and the build context it would build from,
// and scans those *statically*: the build context's dependency lockfiles and any
// already-local referenced image. It never runs `docker build` or pulls an
// image — scanning a compose file must not execute its contents.

// composeFilenames are the names Docker Compose recognizes.
var composeFilenames = map[string]bool{
	"docker-compose.yml":  true,
	"docker-compose.yaml": true,
	"compose.yml":         true,
	"compose.yaml":        true,
}

// ComposeService is one service parsed from a compose file.
type ComposeService struct {
	Name         string   `json:"name"`
	Image        string   `json:"image,omitempty"`         // image: ref, if any
	BuildContext string   `json:"build_context,omitempty"` // resolved build context dir
	Dockerfile   string   `json:"dockerfile,omitempty"`    // resolved Dockerfile path
	BaseImages   []string `json:"base_images,omitempty"`   // FROM refs read from the Dockerfile
}

// ComposeFile is one discovered compose file and the services in it.
type ComposeFile struct {
	Path     string           `json:"path"`
	Services []ComposeService `json:"services"`
	Err      string           `json:"err,omitempty"`
}

type composeDoc struct {
	Services map[string]composeServiceYAML `yaml:"services"`
}

type composeServiceYAML struct {
	Image string       `yaml:"image"`
	Build composeBuild `yaml:"build"`
}

// composeBuild accepts either the short form (build: ./dir) or the long form
// (build: {context: ./dir, dockerfile: Dockerfile.alt}).
type composeBuild struct {
	Context    string
	Dockerfile string
	set        bool
}

func (b *composeBuild) UnmarshalYAML(n *yaml.Node) error {
	b.set = true
	if n.Kind == yaml.ScalarNode {
		b.Context = n.Value
		return nil
	}
	var m struct {
		Context    string `yaml:"context"`
		Dockerfile string `yaml:"dockerfile"`
	}
	if err := n.Decode(&m); err != nil {
		return err
	}
	b.Context, b.Dockerfile = m.Context, m.Dockerfile
	return nil
}

// ScanComposeFiles walks root for compose files and parses their services.
// node_modules/vendor/.git subtrees are skipped. A malformed file is reported
// via its ComposeFile.Err rather than aborting the walk.
func ScanComposeFiles(root string) ([]ComposeFile, error) {
	var out []ComposeFile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "vendor", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if composeFilenames[d.Name()] {
			out = append(out, parseComposeFile(path))
		}
		return nil
	})
	return out, err
}

func parseComposeFile(path string) ComposeFile {
	cf := ComposeFile{Path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		cf.Err = err.Error()
		return cf
	}
	var doc composeDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		cf.Err = "parse: " + err.Error()
		return cf
	}
	dir := filepath.Dir(path)
	names := make([]string, 0, len(doc.Services))
	for n := range doc.Services {
		names = append(names, n)
	}
	sort.Strings(names) // stable output
	for _, name := range names {
		s := doc.Services[name]
		svc := ComposeService{Name: name, Image: strings.TrimSpace(s.Image)}
		if s.Build.set {
			ctx := strings.TrimSpace(s.Build.Context)
			if ctx == "" {
				ctx = "."
			}
			svc.BuildContext = filepath.Clean(filepath.Join(dir, ctx))
			df := strings.TrimSpace(s.Build.Dockerfile)
			if df == "" {
				df = "Dockerfile"
			}
			svc.Dockerfile = filepath.Join(svc.BuildContext, df)
			if b, err := os.ReadFile(svc.Dockerfile); err == nil {
				svc.BaseImages = parseDockerfileFrom(b)
			}
		}
		cf.Services = append(cf.Services, svc)
	}
	return cf
}

// parseDockerfileFrom returns the external base images a Dockerfile builds from.
// It skips "scratch", stage aliases referenced by a later FROM (multi-stage
// builds), and FROMs whose image is an unresolved build arg/variable.
func parseDockerfileFrom(data []byte) []string {
	stages := map[string]bool{}
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if len(line) < 5 || !strings.EqualFold(line[:5], "FROM ") {
			continue
		}
		fields := strings.Fields(line[5:])
		// Skip leading flags such as --platform=linux/amd64.
		i := 0
		for i < len(fields) && strings.HasPrefix(fields[i], "--") {
			i++
		}
		if i >= len(fields) {
			continue
		}
		img := fields[i]
		// A trailing "AS <alias>" names this stage.
		for j := i + 1; j+1 < len(fields); j++ {
			if strings.EqualFold(fields[j], "AS") {
				stages[strings.ToLower(fields[j+1])] = true
			}
		}
		switch {
		case strings.EqualFold(img, "scratch"):
		case stages[strings.ToLower(img)]: // references an earlier stage, not an image
		case strings.Contains(img, "$"): // unresolved ARG/variable
		case seen[img]:
		default:
			seen[img] = true
			out = append(out, img)
		}
	}
	return out
}

// scanCompose discovers compose files under root and scans each service
// passively against the OSV index: the build context's dependency lockfiles,
// and any image it references (image: or a Dockerfile FROM) that is already
// present locally. extract pulls one image's components with the caller's
// chosen extractor; an image that is absent locally surfaces as a note, never a
// build or a pull.
func scanCompose(ctx context.Context, idx *OSVIndex, root string, extract func(string) ([]pkgRef, error)) []TargetReport {
	files, _ := ScanComposeFiles(root)
	var out []TargetReport
	seenImg := map[string]bool{}
	for _, cf := range files {
		if cf.Err != "" {
			out = append(out, TargetReport{Target: "compose " + cf.Path, Kind: "compose", Summary: map[string]int{}, Err: cf.Err})
			continue
		}
		for _, svc := range cf.Services {
			label := fmt.Sprintf("compose %s [%s]", cf.Path, svc.Name)

			// Build-context dependency lockfiles (pure-Go).
			if svc.BuildContext != "" {
				if pkgs, err := ScanLockfiles(svc.BuildContext); err == nil && len(pkgs) > 0 {
					tr := TargetReport{Target: label + " build-deps", Kind: "compose", Summary: map[string]int{}}
					fillTarget(&tr, idx, lockRefs(pkgs))
					out = append(out, tr)
				}
			}

			// Referenced images: the service image and any Dockerfile base image.
			refs := make([]string, 0, 1+len(svc.BaseImages))
			if svc.Image != "" {
				refs = append(refs, svc.Image)
			}
			refs = append(refs, svc.BaseImages...)
			for _, r := range refs {
				if seenImg[r] {
					continue
				}
				seenImg[r] = true
				tr := TargetReport{Target: label + " image " + r, Kind: "compose", Summary: map[string]int{}}
				prefs, err := extract(r)
				switch {
				case errors.Is(err, errNoPackages):
					// Readable image with nothing to match (distroless/scratch).
				case err != nil:
					tr.Err = "image not scanned (not present locally? not built/pulled): " + trimErr(err)
				default:
					fillTarget(&tr, idx, prefs)
				}
				out = append(out, tr)
			}
		}
	}
	return out
}

// lockRefs converts lockfile packages into match refs.
func lockRefs(pkgs []LockPackage) []pkgRef {
	refs := make([]pkgRef, 0, len(pkgs))
	for _, p := range pkgs {
		refs = append(refs, pkgRef{eco: p.Ecosystem, name: p.Name, version: p.Version})
	}
	return refs
}
