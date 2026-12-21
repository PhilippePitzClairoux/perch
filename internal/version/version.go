// Package version reports build information derived from the Go build, with an
// optional override stamped at link time via -ldflags "-X .../version.tag=...".
package version

import "runtime/debug"

// tag can be set at build time: -ldflags "-X github.com/perch/perch/internal/version.tag=v1.2.3".
var tag string

// Info describes the running build.
type Info struct {
	Version  string `json:"version"`  // tag, or VCS revision, or "devel"
	Revision string `json:"revision"` // VCS revision if known
	Modified bool   `json:"modified"` // dirty working tree at build time
	Time     string `json:"time"`     // VCS commit time if known
	Go       string `json:"go"`       // Go toolchain version
}

// Get returns build information, preferring a stamped tag and otherwise reading
// the embedded VCS stamp (go build records it automatically).
func Get() Info {
	in := Info{Version: tag}
	bi, ok := debug.ReadBuildInfo()
	if ok {
		in.Go = bi.GoVersion
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				in.Revision = s.Value
			case "vcs.modified":
				in.Modified = s.Value == "true"
			case "vcs.time":
				in.Time = s.Value
			}
		}
	}
	if in.Version == "" {
		switch {
		case in.Revision != "":
			in.Version = shortRev(in.Revision)
			if in.Modified {
				in.Version += "-dirty"
			}
		default:
			in.Version = "devel"
		}
	}
	return in
}

// String returns a compact one-line version string.
func (in Info) String() string {
	s := in.Version
	if in.Go != "" {
		s += " (" + in.Go + ")"
	}
	return s
}

func shortRev(r string) string {
	if len(r) > 12 {
		return r[:12]
	}
	return r
}
