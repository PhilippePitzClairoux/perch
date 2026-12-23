package event

import "strings"

// Containment describes the container a process runs in.
type Containment struct {
	Runtime    string `json:"runtime"`              // docker, podman, containerd, cri-o, lxc, nspawn, …
	ID         string `json:"id,omitempty"`         // container ID, or the name for lxc and nspawn
	Name       string `json:"name,omitempty"`       // from the engine
	Image      string `json:"image,omitempty"`      // from the engine, as given when it was started
	Supervisor string `json:"supervisor,omitempty"` // ancestor that identified it, if its cgroup did not
	// Verified means only root could have set this container up. An ordinary
	// user can fake the others, so they must never relax a detection.
	Verified bool `json:"verified,omitempty"`
	// Owner is the user who set an unverified container up, if known. Name and
	// Image are then only what that user's own engine says, and that user can
	// make them up. Other users cannot: the kernel tells whose container it is.
	Owner uint32 `json:"owner,omitempty"`
}

// Matches reports whether pat selects this container: by ID (12 or more
// leading characters), name or image, with '*' wildcards. An image given
// without a tag matches every tag.
func (c *Containment) Matches(pat string) bool {
	if c == nil || pat == "" {
		return false
	}
	if len(pat) >= 12 && strings.HasPrefix(c.ID, pat) {
		return true
	}
	repo, _, _ := strings.Cut(c.Image, "@")
	if i := strings.LastIndexByte(repo, ':'); i > strings.LastIndexByte(repo, '/') {
		repo = repo[:i]
	}
	for _, s := range []string{c.ID, c.Name, c.Image, repo} {
		if s != "" && Glob(pat, s) {
			return true
		}
	}
	return pat == "*"
}

// Glob matches a pattern with '*' wildcards (each matches any run of any
// characters, including '/'). Without a '*' it is an exact match.
func Glob(pat, s string) bool {
	first, rest, wild := strings.Cut(pat, "*")
	if !wild {
		return pat == s
	}
	s, ok := strings.CutPrefix(s, first)
	if !ok {
		return false
	}
	parts := strings.Split(rest, "*")
	last := len(parts) - 1
	for _, mid := range parts[:last] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[last])
}
