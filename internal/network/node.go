package network

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/incident"
	"github.com/perch/perch/internal/store"
	"github.com/perch/perch/internal/timeline"
)

const (
	pollEvery = 3 * time.Second  // for new records and changes of the configuration
	callEvery = 20 * time.Second // to tell that this device is there
	// OnlineFor is how long a device counts as online after its last message.
	OnlineFor = 90 * time.Second
	catchUp   = 7 * 24 * time.Hour // of records from before it joined
	keepBytes = 1 << 30            // of all devices
)

// Node is this device in the network.
type Node struct {
	Files
	StateDir string
	Info     func() Info
	// Local is the timeline of this device, Incidents its incidents.
	Local     *timeline.Store
	Incidents *incident.Tracker

	poll time.Duration // pollEvery, but for tests

	mu     sync.Mutex
	recv   *receiver // of the main device
	conf   *Config
	lastOK time.Time // the last answer of the main device
	err    string    // what is wrong now
}

// Run takes part in the network until ctx is done. It follows changes that the
// command line makes to the configuration.
func (n *Node) Run(ctx context.Context) {
	halt := func() {} // ends what runs now, and waits for it
	defer func() { halt() }()
	var running string
	tick := time.NewTicker(cmp.Or(n.poll, pollEvery))
	defer tick.Stop()
	for {
		if c, err := n.Load(); err != nil {
			n.problem(err)
		} else {
			n.mu.Lock()
			n.conf = c
			n.mu.Unlock()
			main := ""
			if c.Main != nil {
				main = c.Main.ID
			}
			if as := strings.Join([]string{c.Role, c.Listen, c.Address, main, c.Joined.String()}, "|"); as != running {
				halt()
				halt = func() {}
				running = as
				n.problem(nil)
				if c.Role != "" {
					sub, stop := context.WithCancel(ctx)
					done := make(chan struct{})
					go func() { defer close(done); n.takePart(sub, c) }()
					halt = func() { stop(); <-done }
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// problem notes what is wrong, and logs it when that changes.
func (n *Node) problem(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	n.mu.Lock()
	changed := n.err != text
	n.err = text
	n.mu.Unlock()
	if changed && err != nil {
		slog.Warn("network of devices", "err", err)
	}
}

// takePart plays the role of this device until ctx is done, or tries to.
func (n *Node) takePart(ctx context.Context, c *Config) {
	for wait := 2 * cmp.Or(n.poll, pollEvery); ; wait = min(2*wait, time.Minute) {
		var err error
		if c.Role == RoleMain {
			err = n.serve(ctx, c)
		} else {
			err = n.send(ctx, c)
		}
		if ctx.Err() != nil {
			return
		}
		n.problem(err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (n *Node) seenFile() string {
	return filepath.Join(n.StateDir, "db", "docs", "devices.json.gz")
}

// serve is the work of the main device.
func (n *Node) serve(ctx context.Context, c *Config) error {
	key, err := n.Key()
	if err != nil {
		return err
	}
	st, err := timeline.New(timeline.Config{Dir: filepath.Join(n.StateDir, "db", "network"), KeepBytes: keepBytes})
	if err != nil {
		return fmt.Errorf("database for the other devices: %w", err)
	}
	defer st.Close()
	r := &receiver{files: n.Files, store: st, devices: map[string]*seen{}}
	if r.have, err = st.Origins(); err != nil {
		return err
	}
	if _, err := store.ReadJSONGz(n.seenFile(), &r.devices); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("list of devices", "err", err)
	}
	if r.devices == nil {
		r.devices = map[string]*seen{}
	}
	for id, d := range r.devices {
		if d == nil {
			delete(r.devices, id)
		}
	}
	conf, err := tlsConfig(key, r.accepts)
	if err != nil {
		return err
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return fmt.Errorf("the other devices cannot connect: %w", err)
	}
	srv := &http.Server{Handler: r.handler(), TLSConfig: conf, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(quiet{}, "", 0)}
	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(limited(l), "", "") }()
	slog.Info("main device of the network", "name", c.Name, "listen", l.Addr().String(), "devices", len(c.Devices))
	n.mu.Lock()
	n.recv = r
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		n.recv = nil
		n.mu.Unlock()
		sub, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		srv.Shutdown(sub)
		cancel()
		srv.Close()
		r.save(n.seenFile())
	}()

	// Its own records go the same way, so that all are in one place.
	id := idOf(publicKey(key))
	out := &outbox{node: n, joined: c.Joined}
	tick := time.NewTicker(cmp.Or(n.poll, pollEvery))
	defer tick.Stop()
	saved := time.Now()
	for {
		if err := out.flush(func(p *push) (uint64, error) { return r.take(id, p, time.Now()) }); err != nil && !errors.Is(err, errTooMany) {
			n.problem(err)
		} else {
			n.problem(nil)
		}
		if time.Since(saved) > 20*time.Second {
			saved = time.Now()
			r.save(n.seenFile())
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-served:
			return err
		case <-tick.C:
		}
	}
}

func (r *receiver) save(file string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.dirty {
		return
	}
	r.dirty = false
	if err := store.WriteJSONGz(file, r.devices, 1); err != nil {
		slog.Warn("list of devices", "err", err)
	}
}

// send is the work of a member.
func (n *Node) send(ctx context.Context, c *Config) error {
	if c.Main == nil {
		return errors.New("the configuration names no main device; leave the network and join again")
	}
	key, err := n.Key()
	if err != nil {
		return err
	}
	cl, err := newClient(key, c.Address, isKey(c.Main.Key))
	if err != nil {
		return err
	}
	defer cl.http.CloseIdleConnections()
	slog.Info("member of a network", "name", c.Name, "main", c.Main.Name, "address", c.Address)
	out := &outbox{node: n, joined: c.Joined}
	tick := time.NewTicker(cmp.Or(n.poll, pollEvery))
	defer tick.Stop()
	for {
		err := out.flush(func(p *push) (uint64, error) {
			var reply pushReply
			err := cl.call(ctx, "/v1/push", p, &reply)
			return reply.Have, err
		})
		if err != nil {
			return err
		}
		if !out.called.IsZero() {
			n.mu.Lock()
			n.lastOK = out.called
			n.mu.Unlock()
			n.problem(nil)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// outbox finds what the main device does not have yet. It keeps nothing: what
// is new is worked out from the timeline and the answers.
type outbox struct {
	node   *Node
	joined time.Time

	epoch  string
	at     uint64 // everything up to here was sent or need not be
	upTo   uint64 // the end of the timeline when it was looked at last
	sent   map[int][32]byte
	called time.Time
}

func (o *outbox) flush(send func(*push) (uint64, error)) error {
	n := o.node
	if o.epoch == "" { // ask where to continue
		epoch, err := n.timelineEpoch()
		if err != nil {
			return err
		}
		have, err := send(&push{Info: n.Info(), Epoch: epoch})
		if err != nil {
			return err
		}
		o.epoch, o.at, o.sent, o.called = epoch, have, map[int][32]byte{}, time.Now()
	}
	// Records of the last moment may not all be there: they are numbered before
	// they are written. So only go as far as the end was the last time.
	upTo := o.upTo
	o.upTo = n.Local.LastSeq()
	for {
		p := &push{Info: n.Info(), Epoch: o.epoch, Incidents: o.changed()}
		next := o.at
		if upTo > o.at {
			var err error
			if p.Records, next, err = n.Local.After(o.at, upTo, o.joined.Add(-catchUp), maxBatch); err != nil {
				return err
			}
		}
		if len(p.Records) == 0 && len(p.Incidents) == 0 && time.Since(o.called) < callEvery {
			o.at = next
			return nil
		}
		if _, err := send(p); err != nil {
			o.epoch = "" // ask again
			return err
		}
		o.at, o.called = next, time.Now()
		for _, i := range p.Incidents {
			o.sent[i.ID] = digest(i)
		}
		if next >= upTo {
			return nil
		}
	}
}

func digest(i incident.Incident) [32]byte {
	b, _ := json.Marshal(i)
	return sha256.Sum256(b)
}

// changed returns the incidents that are not at the main device as they are now.
func (o *outbox) changed() (out []incident.Incident) {
	list := o.node.Incidents.List()
	slices.SortFunc(list, func(a, b incident.Incident) int { return b.Last.Compare(a.Last) })
	for _, i := range list[:min(len(list), maxIncidents)] {
		if i.Links = nil; o.sent[i.ID] != digest(i) {
			if out = append(out, i); len(out) == 20 {
				break // the next time
			}
		}
	}
	return out
}

// timelineEpoch returns the name of the present timeline. It is kept with it,
// so that a new timeline gets another.
func (n *Node) timelineEpoch() (string, error) {
	dir := n.Local.Dir()
	if dir == "" {
		return "", errors.New("the network needs a timeline with a database (settings timeline, timeline-dir and timeline-file)")
	}
	file := filepath.Join(dir, "epoch")
	b, err := os.ReadFile(file)
	if s := strings.TrimSpace(string(b)); err == nil && epochName.MatchString(s) {
		return s, nil
	}
	b = make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := hex.EncodeToString(b)
	return s, writeFile(file, []byte(s+"\n"))
}

// Devices tells the console about the network.
func (n *Node) Devices() timeline.DeviceList {
	n.mu.Lock()
	c, r, lastOK, problem := n.conf, n.recv, n.lastOK, n.err
	n.mu.Unlock()
	if c == nil {
		c = &Config{}
	}
	out := timeline.DeviceList{Role: c.Role, Name: c.Name, Problem: problem, Devices: []timeline.Device{}}
	if c.Role == RoleMember && c.Main != nil {
		out.Devices = append(out.Devices, timeline.Device{ID: c.Main.ID, Name: c.Main.Name, Main: true, Joined: c.Main.Joined,
			Last: lastOK, Online: time.Since(lastOK) < OnlineFor, Address: c.Address})
	}
	if c.Role != RoleMain || r == nil {
		return out
	}
	key, err := n.Key()
	if err != nil {
		return out
	}
	self := Peer{ID: idOf(publicKey(key)), Name: c.Name, Joined: c.Joined}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, p := range append([]Peer{self}, c.Devices...) {
		d := timeline.Device{ID: p.ID, Name: p.Name, Self: i == 0, Main: i == 0, Joined: p.Joined}
		if s := r.devices[p.ID]; s != nil {
			d.Last, d.Online, d.Version, d.Kernel, d.Skew = s.Last, time.Since(s.Last) < OnlineFor, s.Info.Version, s.Info.Kernel, int(s.Skew.Seconds())
			for _, i := range s.Incidents {
				if i.Status == incident.Open {
					d.Incidents++
				}
			}
		}
		out.Devices = append(out.Devices, d)
	}
	return out
}

// Records returns the records of all devices; nil unless this is the main one.
func (n *Node) Records() *timeline.Store {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.recv == nil {
		return nil
	}
	return n.recv.store
}

// Others returns the incidents of the other devices, by name of the device.
func (n *Node) Others() []timeline.DeviceIncident {
	n.mu.Lock()
	c, r := n.conf, n.recv
	n.mu.Unlock()
	if c == nil || r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []timeline.DeviceIncident
	for _, p := range c.Devices {
		if s := r.devices[p.ID]; s != nil {
			for _, i := range s.Incidents {
				out = append(out, timeline.DeviceIncident{Device: p.Name, Incident: i})
			}
		}
	}
	slices.SortFunc(out, func(a, b timeline.DeviceIncident) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.ID, b.ID)) })
	return out
}

// Status returns what the command line shows: the configuration without
// secrets, and when each device was heard of.
func Status(stateDir string) (*Config, map[string]time.Time, error) {
	f := At(stateDir)
	c, err := f.Load()
	if err != nil {
		return nil, nil, err
	}
	c.Invites = nil
	var devices map[string]*seen
	store.ReadJSONGz((&Node{StateDir: stateDir}).seenFile(), &devices)
	last := map[string]time.Time{}
	for id, d := range devices {
		if d != nil {
			last[id] = d.Last
		}
	}
	return c, last, nil
}
