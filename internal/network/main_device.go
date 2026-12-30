package network

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/netutil"

	"github.com/perch/perch/internal/incident"
	"github.com/perch/perch/internal/timeline"
)

// seen is what the main device knows about another.
type seen struct {
	Info      Info                `json:"info"`
	Last      time.Time           `json:"last"`
	Skew      time.Duration       `json:"skew,omitempty"` // of its clock
	Incidents []incident.Incident `json:"incidents,omitempty"`

	since time.Time // of the count
	count int
}

// receiver stores what the devices send.
type receiver struct {
	files Files
	store *timeline.Store

	mu      sync.Mutex
	devices map[string]*seen           // by ID
	have    map[string]timeline.Origin // the last record of each
	dirty   bool
}

func (r *receiver) device(id string) *seen {
	d := r.devices[id]
	if d == nil {
		d = &seen{}
		r.devices[id] = d
	}
	return d
}

var errTooMany = errors.New("too many records within an hour")

// take stores what a device sent.
func (r *receiver) take(id string, p *push, now time.Time) (uint64, error) {
	if !epochName.MatchString(p.Epoch) || len(p.Records) > maxBatch || len(p.Incidents) > maxIncidents {
		return 0, errors.New("unusable message")
	}
	for i := range p.Records {
		if err := checkRecord(&p.Records[i], now); err != nil {
			return 0, err
		}
	}
	for i := range p.Incidents {
		if err := checkIncident(&p.Incidents[i]); err != nil {
			return 0, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.device(id)
	d.Info, d.Last, r.dirty = p.Info, now, true
	d.Info.Name, d.Info.Version, d.Info.Kernel = cut(d.Info.Name, 40), cut(d.Info.Version, 60), cut(d.Info.Kernel, 100)
	if d.Skew = p.Info.Time.Sub(now).Round(time.Second); d.Skew.Abs() < time.Minute {
		d.Skew = 0
	}
	if now.Sub(d.since) > time.Hour {
		d.since, d.count = now, 0
	}
	at := r.have[id]
	if at.Epoch != p.Epoch {
		at = timeline.Origin{Epoch: p.Epoch}
	}
	for _, rec := range p.Records {
		if rec.Seq <= at.Seq {
			continue // came before, but the reply was lost
		}
		if d.count >= maxPerHour {
			return at.Seq, errTooMany
		}
		next := timeline.Origin{Epoch: p.Epoch, Seq: rec.Seq}
		if err := r.store.AppendFrom(id, next, rec); err != nil {
			return at.Seq, fmt.Errorf("storing: %w", err)
		}
		at, d.count = next, d.count+1
		r.have[id] = at
	}
	for _, i := range p.Incidents {
		if n := slices.IndexFunc(d.Incidents, func(o incident.Incident) bool { return o.ID == i.ID }); n >= 0 {
			d.Incidents[n] = i
		} else {
			d.Incidents = append(d.Incidents, i)
		}
	}
	if extra := len(d.Incidents) - maxIncidents; extra > 0 {
		slices.SortFunc(d.Incidents, func(a, b incident.Incident) int { return a.Last.Compare(b.Last) })
		d.Incidents = slices.Delete(d.Incidents, 0, extra)
	}
	return at.Seq, nil
}

// join lets a device in that knows the secret of an invitation.
func (r *receiver) join(key []byte, q *joinRequest, now time.Time) (joinReply, error) {
	var reply joinReply
	hash := sha256.Sum256(q.Secret)
	err := r.files.Update(func(c *Config) error {
		i := slices.IndexFunc(c.Invites, func(i invite) bool {
			return subtle.ConstantTimeCompare(i.Hash, hash[:]) == 1 && now.Before(i.Expires)
		})
		if c.Role != RoleMain || i < 0 {
			return errors.New("the code is used up or too old; get another with perch network invite")
		}
		c.Invites = slices.Delete(c.Invites, i, i+1)
		p := Peer{ID: idOf(key), Name: cleanName(q.Info.Name), Key: key, Joined: now}
		c.Devices = slices.DeleteFunc(c.Devices, func(o Peer) bool { return o.ID == p.ID })
		if len(c.Devices) >= maxDevices {
			return fmt.Errorf("the network has %d devices already", maxDevices)
		}
		base := p.Name
		for n := 2; p.Name == c.Name || slices.ContainsFunc(c.Devices, func(o Peer) bool { return o.Name == p.Name }); n++ {
			p.Name = fmt.Sprintf("%s-%d", base, n)
		}
		c.Devices = append(c.Devices, p)
		reply = joinReply{Name: p.Name, Main: c.Name}
		return nil
	})
	return reply, err
}

// member returns the device with a key.
func member(c *Config, key []byte) (Peer, bool) {
	i := slices.IndexFunc(c.Devices, func(p Peer) bool { return isKey(p.Key)(key) })
	if i < 0 {
		return Peer{}, false
	}
	return c.Devices[i], true
}

func (r *receiver) handler() http.Handler {
	mux := http.NewServeMux()
	read := func(w http.ResponseWriter, req *http.Request, v any) bool {
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxBody)).Decode(v); err != nil {
			http.Error(w, "unreadable message", http.StatusBadRequest)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, req *http.Request) {
		var q joinRequest
		if !read(w, req, &q) {
			return
		}
		reply, err := r.join(peerKey(req.TLS), &q, time.Now())
		if err != nil {
			slog.Warn("a device could not join the network", "from", req.RemoteAddr, "err", err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		slog.Info("a device joined the network", "name", reply.Name, "from", req.RemoteAddr)
		json.NewEncoder(w).Encode(reply)
	})
	mux.HandleFunc("POST /v1/push", func(w http.ResponseWriter, req *http.Request) {
		// Checked for each request: it may have been removed since it connected.
		c, err := r.files.Load()
		if err != nil {
			http.Error(w, "not now", http.StatusInternalServerError)
			return
		}
		p, ok := member(c, peerKey(req.TLS))
		if !ok {
			http.Error(w, "this device is not in the network", http.StatusForbidden)
			return
		}
		var m push
		if !read(w, req, &m) {
			return
		}
		have, err := r.take(p.ID, &m, time.Now())
		switch {
		case errors.Is(err, errTooMany):
			slog.Warn("a device sends too much; the rest has to wait", "device", p.Name)
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		case err != nil:
			slog.Warn("a device sent something unusable", "device", p.Name, "err", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
		default:
			json.NewEncoder(w).Encode(pushReply{Have: have})
		}
	})
	return mux
}

// quiet drops the messages of net/http about connections that failed, which any
// port scan would cause.
type quiet struct{}

func (quiet) Write(b []byte) (int, error) {
	slog.Debug("network", "msg", strings.TrimSpace(string(b)))
	return len(b), nil
}

// accepts reports whether to talk to the holder of a key at all: a member, or
// anybody while there is an invitation.
func (r *receiver) accepts(key []byte) bool {
	c, err := r.files.Load()
	if err != nil {
		return false
	}
	_, ok := member(c, key)
	return ok || slices.ContainsFunc(c.Invites, func(i invite) bool { return time.Now().Before(i.Expires) })
}

func limited(l net.Listener) net.Listener { return netutil.LimitListener(l, 4*maxDevices) }
