// Package localauth authenticates local administrators with their system
// password, through PAM.
package localauth

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
)

var (
	ErrCredentials = errors.New("wrong username or password")
	ErrNotAdmin    = errors.New("this account is not an administrator")
	ErrUnavailable = errors.New("password checking is unavailable on this system")
)

// DefaultAdminGroups are the groups distributions give sudo rights to.
var DefaultAdminGroups = []string{"sudo", "wheel", "admin"}

// services are the PAM configurations tried, first existing one wins. "perch"
// lets an administrator choose a policy. "su" must never be listed: it lets
// root, which perch runs as, through without a password. "other" is PAM's
// fallback policy: the normal password check on Debian without sudo, and a
// refusal on most other systems.
var services = []string{"perch", "password-auth", "sudo", "system-auth", "other"}

var pamDirs = []string{"/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d"}

// PAM authenticates members of the admin groups, and root.
type PAM struct {
	service string
	groups  []string
}

// New prepares PAM authentication. It fails if libpam or a usable service
// configuration is missing; the returned value then rejects every login.
func New(groups []string) (*PAM, error) {
	p := &PAM{groups: groups}
	if !loadPAM() {
		return p, errors.New("cannot load libpam.so.0")
	}
	if p.service = findService(pamDirs); p.service == "" {
		return p, errors.New("no PAM service found (tried " + strings.Join(services, ", ") + ")")
	}
	return p, nil
}

func findService(dirs []string) string {
	for _, s := range services {
		for _, d := range dirs {
			if st, err := os.Stat(filepath.Join(d, s)); err == nil && st.Mode().IsRegular() {
				return s
			}
		}
	}
	return ""
}

// Service is the PAM service in use.
func (p *PAM) Service() string { return p.service }

// Authenticate checks the password and that the account is an administrator,
// and returns the account's name.
func (p *PAM) Authenticate(name, password string) (string, error) {
	if p.service == "" {
		return "", ErrUnavailable
	}
	if !plausible(name, 256) || password == "" || len(password) > 1024 || strings.ContainsRune(password, 0) {
		return "", ErrCredentials
	}
	account, ok := pamCheck(p.service, name, password)
	if !ok {
		return "", ErrCredentials
	}
	if !p.IsAdmin(account) {
		return "", ErrNotAdmin
	}
	return account, nil
}

func plausible(name string, limit int) bool {
	return name != "" && len(name) <= limit && !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// IsAdmin reports whether the account is root or in an admin group.
func (p *PAM) IsAdmin(name string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	if u.Uid == "0" {
		return true
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, g := range p.groups {
		if gr, err := user.LookupGroup(g); err == nil && slices.Contains(gids, gr.Gid) {
			return true
		}
	}
	return false
}

// Exists reports whether name is a local account.
func (p *PAM) Exists(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}
