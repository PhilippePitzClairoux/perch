// Package network connects the perches of several computers. One is the main
// device: the others send it their alerts, responses and incidents. A device
// joins with a one-time code, and from then on both sides accept only each
// other's key. See docs/network-plan.md.
package network

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Roles of a device.
const (
	RoleMain   = "main"
	RoleMember = "member"
)

const (
	// DefaultListen is where the main device waits for the others.
	DefaultListen = ":7118"
	inviteFor     = 10 * time.Minute
	maxDevices    = 64
)

// Peer is another device.
type Peer struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Key    []byte    `json:"key"` // its Ed25519 public key
	Joined time.Time `json:"joined"`
}

// Config is what a device knows about its network.
type Config struct {
	Role   string `json:"role,omitempty"` // "" if it is in none
	Name   string `json:"name"`           // of this device
	Listen string `json:"listen,omitempty"`
	// Main is the main device, for a member; Address is where it is reached.
	Main    *Peer  `json:"main,omitempty"`
	Address string `json:"address,omitempty"`
	// Devices are the members, for the main device.
	Devices []Peer   `json:"devices,omitempty"`
	Invites []invite `json:"invites,omitempty"`
	// Joined is when this device came to the network.
	Joined time.Time `json:"joined,omitzero"`
}

// invite allows one device to join. The secret itself is only in the code.
type invite struct {
	Hash    []byte    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// Files are the key and configuration of this device, in a folder.
type Files struct{ dir string }

// At returns the files of the network under a state directory.
func At(stateDir string) Files { return Files{filepath.Join(stateDir, "network")} }

func (f Files) config() string { return filepath.Join(f.dir, "network.json") }

// Load returns the configuration; that of a device in no network if there is none.
func (f Files) Load() (*Config, error) {
	c := &Config{}
	b, err := os.ReadFile(f.config())
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err == nil {
		err = json.Unmarshal(b, c)
	}
	if err != nil {
		return nil, fmt.Errorf("configuration of the network: %w", err)
	}
	return c, nil
}

// Update changes the configuration. perch and the command line may do so at the
// same time.
func (f Files) Update(change func(*Config) error) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(f.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	c, err := f.Load()
	if err != nil {
		return err
	}
	if err := change(c); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(f.config(), append(b, '\n'))
}

func writeFile(name string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), ".new-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	return err
}

// Key returns the key of this device, and makes one the first time.
func (f Files) Key() (ed25519.PrivateKey, error) {
	name := filepath.Join(f.dir, "key.pem")
	b, err := os.ReadFile(name)
	if err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("%s holds no key", name)
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if key, ok := k.(ed25519.PrivateKey); ok {
			return key, nil
		}
		return nil, fmt.Errorf("%s holds another kind of key", name)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return nil, err
	}
	return key, writeFile(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// idOf returns the ID of the device with a key.
func idOf(key []byte) string {
	h := sha256.Sum256(key)
	return hex.EncodeToString(h[:8])
}

func publicKey(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

// cleanName makes a name fit to be shown and typed.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.", r)) {
			return r
		}
		return '-'
	}, strings.TrimSpace(s))
	if s = strings.Trim(s[:min(len(s), 40)], "-."); s == "" {
		return "device"
	}
	return s
}

// Create makes this device the main one of a new network.
func (f Files) Create(name, listen string) error {
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return fmt.Errorf("address to listen on: %w", err)
	}
	if _, err := f.Key(); err != nil {
		return err
	}
	return f.Update(func(c *Config) error {
		if c.Role != "" {
			return fmt.Errorf("this device is already in a network, as %s; see perch network leave", c.Role)
		}
		*c = Config{Role: RoleMain, Name: cleanName(name), Listen: listen, Joined: time.Now()}
		return nil
	})
}

// Code is what a device needs to join: where the main device is, its key, so
// that nobody can take its place, and a secret that works once.
type Code struct {
	Address string
	keyHash []byte // SHA-256
	secret  []byte
}

const codePrefix = "perch1-"

var codeLetters = base32.StdEncoding.WithPadding(base32.NoPadding)

func (c Code) String() string {
	return codePrefix + codeLetters.EncodeToString(slices.Concat(c.secret, c.keyHash)) + "@" + c.Address
}

// ParseCode reads a code.
func ParseCode(s string) (Code, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), codePrefix)
	letters, addr, ok2 := strings.Cut(rest, "@")
	b, err := codeLetters.DecodeString(letters)
	if !ok || !ok2 || err != nil || len(b) != 16+sha256.Size {
		return Code{}, errors.New("this is not a complete code; copy all of the line that perch network invite printed")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return Code{}, fmt.Errorf("address in the code: %w", err)
	}
	return Code{Address: addr, secret: b[:16], keyHash: b[16:]}, nil
}

// Invite returns a code for one more device. host is where the others reach
// this one.
func (f Files) Invite(host string) (Code, time.Time, error) {
	key, err := f.Key()
	if err != nil {
		return Code{}, time.Time{}, err
	}
	hash := sha256.Sum256(publicKey(key))
	code := Code{keyHash: hash[:], secret: make([]byte, 16)}
	if _, err := rand.Read(code.secret); err != nil {
		return Code{}, time.Time{}, err
	}
	until := time.Now().Add(inviteFor)
	err = f.Update(func(c *Config) error {
		if c.Role != RoleMain {
			return errors.New("only the main device can invite others; perch network create makes this one the main device")
		}
		if len(c.Devices) >= maxDevices {
			return fmt.Errorf("the network has %d devices already", maxDevices)
		}
		_, port, err := net.SplitHostPort(c.Listen)
		if err != nil {
			return err
		}
		code.Address = net.JoinHostPort(host, port)
		h := sha256.Sum256(code.secret)
		c.Invites = append(slices.DeleteFunc(c.Invites, func(i invite) bool { return time.Now().After(i.Expires) }), invite{h[:], until})
		return nil
	})
	return code, until, err
}

// Remove takes a device out of the network, by name or ID.
func (f Files) Remove(which string) (Peer, error) {
	var gone Peer
	err := f.Update(func(c *Config) error {
		i := slices.IndexFunc(c.Devices, func(p Peer) bool { return p.ID == which || p.Name == which })
		if i < 0 {
			return fmt.Errorf("no device %q in the network", which)
		}
		gone = c.Devices[i]
		c.Devices = slices.Delete(c.Devices, i, i+1)
		return nil
	})
	return gone, err
}

// Leave ends the membership of this device. If it is the main one, the network
// ends for all. The next time it joins with another key.
func (f Files) Leave() error {
	err := f.Update(func(c *Config) error {
		if c.Role == "" {
			return errors.New("this device is in no network")
		}
		*c = Config{Name: c.Name}
		return nil
	})
	if err != nil {
		return err
	}
	return os.Remove(filepath.Join(f.dir, "key.pem"))
}
