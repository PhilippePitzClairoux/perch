// Package localauth authenticates the user who started perch with their system
// password, through PAM.
package localauth

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

var (
	ErrCredentials = errors.New("wrong username or password")
	ErrNotOwner    = errors.New("only the user who started perch can sign in")
	ErrUnavailable = errors.New("password checking is unavailable on this system")
)

// services are the PAM configurations tried, first existing one wins. "perch"
// lets the operator choose a policy. "su" must never be listed: it lets
// root, which perch runs as, through without a password. "other" is PAM's
// fallback policy: the normal password check on Debian without sudo, and a
// refusal on most other systems.
var services = []string{"perch", "password-auth", "sudo", "system-auth", "other"}

var pamDirs = []string{"/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d"}

// PAM authenticates one account.
type PAM struct {
	service string
	uid     string
}

// New prepares PAM authentication of owner. It fails if libpam or a usable service
// configuration is missing; the returned value then rejects every login.
func New(owner *user.User) (*PAM, error) {
	p := &PAM{uid: owner.Uid}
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

// Authenticate checks the password and returns the account's name. Passwords
// of other accounts are not checked, so perch cannot be used to guess them.
func (p *PAM) Authenticate(name, password string) (string, error) {
	if p.service == "" {
		return "", ErrUnavailable
	}
	if !plausible(name, 256) || password == "" || len(password) > 1024 || strings.ContainsRune(password, 0) {
		return "", ErrCredentials
	}
	if !p.Allowed(name) {
		return "", ErrNotOwner
	}
	account, ok := pamCheck(p.service, name, password)
	if !ok {
		return "", ErrCredentials
	}
	if !p.Allowed(account) { // PAM may have mapped the name
		return "", ErrNotOwner
	}
	return account, nil
}

func plausible(name string, limit int) bool {
	return name != "" && len(name) <= limit && !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// Allowed reports whether name is the account that may sign in.
func (p *PAM) Allowed(name string) bool {
	if !plausible(name, 256) {
		return false
	}
	u, err := user.Lookup(name)
	return err == nil && u.Uid == p.uid
}

// Starter finds the person who started this process, looking through sudo and
// the like. It is root if nobody did, as for a system service.
func Starter() (*user.User, error) {
	login, _ := os.ReadFile("/proc/self/loginuid")
	return starter(os.Getuid(), os.Getenv, strings.TrimSpace(string(login)))
}

func starter(uid int, env func(string) string, loginUID string) (*user.User, error) {
	if uid != 0 {
		return user.LookupId(strconv.Itoa(uid)) // the environment is not to be trusted
	}
	for _, id := range []string{env("SUDO_UID"), env("PKEXEC_UID")} {
		if id != "" && id != "0" {
			return user.LookupId(id)
		}
	}
	if name := env("DOAS_USER"); name != "" && name != "root" {
		return user.Lookup(name)
	}
	// Set at login and kept by su. All ones means no login.
	if loginUID != "" && loginUID != "0" && loginUID != "4294967295" {
		return user.LookupId(loginUID)
	}
	return user.LookupId("0")
}

// Exists reports whether name is a local account.
func (p *PAM) Exists(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}
