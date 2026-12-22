// Command perch-beacon is a small, portable dead-man's-switch heartbeat for
// hosts where the full perch eBPF sensor does not run — in particular ARM
// single-board computers such as a Raspberry Pi. It emits a forward-secure,
// hash-chained, authenticated liveness + integrity beacon to an out-of-band
// sink (remote syslog over TLS, and/or a local append-only file). A verifier
// elsewhere turns silence, a sequence gap, or a bad MAC into an alarm.
//
// It imports only pure-Go, architecture-neutral packages, so it builds and runs
// on every Raspberry Pi generation (arm64, armv7, armv6).
//
// Usage:
//
//	perch-beacon enroll [-seed-out FILE]
//	perch-beacon run   -seed-file FILE [-interval D] [-syslog HOST:PORT] [-chain FILE] [-files a,b] [-ima] [-state FILE] [-once]
//	perch-beacon verify -seed-file FILE [-pubkey FILE] [-interval D] [-grace D] [FILE|-]
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/perch/perch/internal/attest"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "run":
		err = runBeacon(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "watch":
		err = runWatch(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "perch-beacon: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "perch-beacon:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `perch-beacon — portable dead-man's-switch heartbeat (runs on a Raspberry Pi)

  perch-beacon enroll [-seed-out FILE]
      Generate a fresh seed. Share it with the verifier out of band.
      Do NOT leave the seed on the monitored host (it would let an attacker
      who reads it rewrite history). Prefer piping it straight to the verifier.

  perch-beacon run -seed-file FILE [options]
      Emit a heartbeat every -interval. Options:
        -interval D     time between beats (default 1m)
        -syslog H:P     send to a remote syslog collector over TLS
        -syslog-insecure  use plaintext TCP (trusted local relay only)
        -chain FILE     also append entries to a local append-only file
        -files a,b,c    hash these files into each beat (integrity)
        -ima            include a digest of the kernel IMA measurement log
        -sign-key FILE  ed25519 private key (seed) to also sign each entry
        -state FILE     persist ratchet state so a restart resumes the chain
        -tpm            include a TPM PCR quote in each beat (build with
                        -tags tpm; the one signal a ring-0 attacker cannot forge)
        -tpm-device D   TPM device (default /dev/tpmrm0)
        -tpm-pcrs L     PCR indexes to quote (default 0,1,7)
        -once           emit a single beat and exit (for testing)

  perch-beacon verify -seed-file FILE [options] [FILE|-]
      Replay a chain and report breaks / silence. Options:
        -pubkey FILE    ed25519 public key to also check signatures
        -interval D     expected beat interval (for silence detection)
        -grace D        extra slack before declaring silence (default 30s)
      A build with -tags tpm also verifies any embedded TPM PCR quote and pins
      the attestation key + PCR digest (TOFU), failing on a change.

  perch-beacon watch -peer-seed FILE -chain FILE -interval D [options]
      Continuously watch a PEER's heartbeat chain (mutual watch): two hosts each
      run 'beacon run' into a file the other can read, and 'beacon watch' over
      the peer's file — so a silenced or tampered peer raises an alarm here.
        -peer-seed FILE  the peer's seed (shared out of band)
        -peer-pubkey FILE  the peer's ed25519 public key (if it signs)
        -chain FILE      the peer's append-only chain file to read
        -interval D      the peer's expected beat interval
        -grace D         extra slack before declaring silence (default 30s)
        -poll D          how often to re-read the chain (default interval/4)
        -once            check once and exit (nonzero if silent/tampered)
`)
}

// ---- enroll ----------------------------------------------------------------

func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	out := fs.String("seed-out", "", "write the seed to this file (0600) instead of stdout")
	fs.Parse(args)

	seed, err := attest.NewSeed()
	if err != nil {
		return err
	}
	hexSeed := hex.EncodeToString(seed)
	if *out != "" {
		if err := os.WriteFile(*out, []byte(hexSeed+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "seed written to %s (0600). Copy it to the verifier, then remove it from this host.\n", *out)
		return nil
	}
	fmt.Println(hexSeed)
	fmt.Fprintln(os.Stderr, "Share this seed with the verifier out of band; do not persist it on this host.")
	return nil
}

// ---- run -------------------------------------------------------------------

func runBeacon(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	seedFile := fs.String("seed-file", "", "file holding the hex seed (or set PERCH_BEACON_SEED)")
	interval := fs.Duration("interval", time.Minute, "time between heartbeats")
	syslogAddr := fs.String("syslog", "", "remote syslog collector host:port (TLS)")
	syslogInsecure := fs.Bool("syslog-insecure", false, "use plaintext TCP syslog (trusted local relay only)")
	chainFile := fs.String("chain", "", "append entries to this local file (0600)")
	filesCSV := fs.String("files", "", "comma-separated files to hash into each beat")
	ima := fs.Bool("ima", false, "include a digest of the kernel IMA measurement log")
	signKey := fs.String("sign-key", "", "ed25519 private key seed file to sign entries")
	stateFile := fs.String("state", "", "persist ratchet state here so a restart resumes the chain (0600)")
	tpmOn := fs.Bool("tpm", false, "include a TPM PCR quote in each beat (requires a build with -tags tpm)")
	tpmDevice := fs.String("tpm-device", "/dev/tpmrm0", "TPM resource-manager device")
	tpmPCRs := fs.String("tpm-pcrs", "0,1,7", "comma-separated PCR indexes to quote")
	once := fs.Bool("once", false, "emit a single heartbeat and exit")
	fs.Parse(args)

	seed, err := loadSeed(*seedFile)
	if err != nil {
		return err
	}

	var tpmAdd func(map[string]any) error
	if *tpmOn {
		pcrs, perr := parseUintCSV(*tpmPCRs)
		if perr != nil {
			return perr
		}
		add, closeFn, terr := newTPMState(*tpmDevice, pcrs)
		if terr != nil {
			return terr
		}
		tpmAdd = add
		defer closeFn()
	}
	var opt attest.Options
	if *signKey != "" {
		priv, err := loadEd25519Private(*signKey)
		if err != nil {
			return err
		}
		opt.Signer = priv
	}

	// Build or resume the chain.
	var chain *attest.Chain
	if cp, ok, err := loadCheckpoint(*stateFile); err != nil {
		return err
	} else if ok {
		chain = attest.ResumeChain(cp, opt)
	} else {
		if chain, err = attest.NewChain(seed, opt); err != nil {
			return err
		}
	}

	// Assemble sinks.
	var sinks attest.MultiSink
	if *chainFile != "" {
		fs, err := attest.NewFileSink(*chainFile)
		if err != nil {
			return err
		}
		sinks = append(sinks, fs)
	}
	if *syslogAddr != "" {
		ss, err := attest.NewSyslogSink(attest.SyslogConfig{Addr: *syslogAddr, Plaintext: *syslogInsecure})
		if err != nil {
			return err
		}
		sinks = append(sinks, ss)
	}
	if len(sinks) == 0 {
		// With no sink the beacon is pointless; default to stdout so a first run
		// visibly works and can be piped to a verifier.
		sinks = append(sinks, stdoutSink{})
	}

	files := splitCSV(*filesCSV)
	state := func() (any, error) {
		d := hostDigest(files, *ima)
		if tpmAdd != nil {
			if err := tpmAdd(d); err != nil {
				return nil, err
			}
		}
		return d, nil
	}

	prod := attest.New(attest.Config{Interval: *interval, Chain: chain, Sink: sinks, State: state}, nil)

	// Persist the checkpoint after each beat (best effort).
	saveState := func() {
		if *stateFile == "" {
			return
		}
		_ = saveCheckpoint(*stateFile, chain.Checkpoint())
	}

	if *once {
		ctx := context.Background()
		runOneBeat(prod, ctx)
		saveState()
		return sinks.Close()
	}

	ctx, cancel := signalContext()
	defer cancel()

	// Wrap Run so we checkpoint on every tick. The producer's Run does the
	// timing; we tee the checkpoint by running our own loop here instead.
	tick := time.NewTicker(*interval)
	defer tick.Stop()
	runOneBeat(prod, ctx)
	saveState()
	for {
		select {
		case <-ctx.Done():
			return sinks.Close()
		case <-tick.C:
			runOneBeat(prod, ctx)
			saveState()
		}
	}
}

func runOneBeat(p *attest.Producer, ctx context.Context) { p.Beat(ctx) }

// ---- verify ----------------------------------------------------------------

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	seedFile := fs.String("seed-file", "", "file holding the hex seed")
	pubFile := fs.String("pubkey", "", "ed25519 public key file to check signatures")
	interval := fs.Duration("interval", 0, "expected beat interval (enables silence detection)")
	grace := fs.Duration("grace", 30*time.Second, "slack before declaring silence")
	fs.Parse(args)

	seed, err := loadSeed(*seedFile)
	if err != nil {
		return err
	}
	var pub ed25519.PublicKey
	if *pubFile != "" {
		if pub, err = loadEd25519Public(*pubFile); err != nil {
			return err
		}
	}
	v, err := attest.NewVerifier(seed, pub)
	if err != nil {
		return err
	}
	qc := newQuoteChecker() // build-tagged: real verifier with -tags tpm, else a presence warning
	quotes := 0

	in := os.Stdin
	if rest := fs.Args(); len(rest) > 0 && rest[0] != "-" {
		f, err := os.Open(rest[0])
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		e, err := attest.ParseEntry([]byte(line))
		if err != nil {
			return fmt.Errorf("line %d: %w", n+1, err)
		}
		if err := v.Verify(e); err != nil {
			return fmt.Errorf("line %d (seq %d): %w", n+1, e.Seq, err)
		}
		if block, ok := tpmBlock(e.Payload); ok {
			quotes++
			note, qerr := qc.check(block)
			if qerr != nil {
				return fmt.Errorf("line %d (seq %d): TPM quote: %w", n+1, e.Seq, qerr)
			}
			if note != "" {
				fmt.Println(note)
			}
		}
		n++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	fmt.Printf("verified %d entries; next expected seq %d\n", n, v.Next())
	if quotes > 0 {
		fmt.Printf("TPM quotes: %d checked\n", quotes)
	}
	if last := v.LastTime(); !last.IsZero() {
		fmt.Printf("last beat: %s\n", last.Format(time.RFC3339))
		if *interval > 0 {
			if v.Silent(time.Now(), *interval, *grace, time.Time{}) {
				return fmt.Errorf("DEAD MAN'S SWITCH: no heartbeat for more than %s (last %s)", (*interval + *grace), last.Format(time.RFC3339))
			}
			fmt.Println("liveness: OK (within interval+grace)")
		}
	}
	return nil
}

// quoteChecker inspects the optional TPM-quote block in a heartbeat payload.
// The concrete implementation is build-tagged: with -tags tpm it verifies the
// quote and pins the attestation key + PCR digest (TOFU); without the tag it
// only notes, once, that quotes are present but cannot be verified by this
// build. check returns a human note (shown to the user) and an error on a
// verification failure or a pinned-value change.
type quoteChecker interface {
	check(block map[string]any) (note string, err error)
}

// tpmBlock extracts the "tpm" object from a heartbeat payload, if present.
func tpmBlock(payload []byte) (map[string]any, bool) {
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, false
	}
	t, ok := m["tpm"].(map[string]any)
	return t, ok
}

// ---- watch (peer mutual-watch) ---------------------------------------------

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	peerSeed := fs.String("peer-seed", "", "the peer's hex seed file (shared out of band)")
	peerPub := fs.String("peer-pubkey", "", "the peer's ed25519 public key file")
	chainFile := fs.String("chain", "", "the peer's append-only chain file to read")
	interval := fs.Duration("interval", time.Minute, "the peer's expected beat interval")
	grace := fs.Duration("grace", 30*time.Second, "slack before declaring silence")
	poll := fs.Duration("poll", 0, "how often to re-read the chain (default interval/4)")
	once := fs.Bool("once", false, "check once and exit (nonzero if silent or tampered)")
	fs.Parse(args)

	if *chainFile == "" {
		return fmt.Errorf("watch: -chain FILE is required")
	}
	seed, err := loadSeed(*peerSeed)
	if err != nil {
		return err
	}
	var pub ed25519.PublicKey
	if *peerPub != "" {
		if pub, err = loadEd25519Public(*peerPub); err != nil {
			return err
		}
	}
	v, err := attest.NewVerifier(seed, pub)
	if err != nil {
		return err
	}
	w := attest.NewWatcher(v, *interval, *grace, time.Now())

	pollEvery := *poll
	if pollEvery <= 0 {
		pollEvery = *interval / 4
		if pollEvery < time.Second {
			pollEvery = time.Second
		}
	}

	// alarmed tracks whether we are currently in an alarm state, so transitions
	// are reported once rather than every poll.
	silentAlarmed := false
	check := func() (bad bool) {
		entries, perr := readChainFile(*chainFile)
		if perr != nil {
			fmt.Printf("ALERT PEER_CHAIN_UNREADABLE: %v\n", perr)
			return true
		}
		now := time.Now()
		n, verr := w.Observe(entries)
		if verr != nil {
			fmt.Printf("ALERT PEER_CHAIN_BROKEN seq=%d: %v\n", w.Next(), verr)
			return true
		}
		if n > 0 {
			if silentAlarmed {
				fmt.Printf("RECOVERED peer heartbeat resumed (seq now %d)\n", w.Next())
				silentAlarmed = false
			}
		}
		if w.Silent(now) {
			if !silentAlarmed {
				fmt.Printf("ALERT PEER_SILENT no heartbeat for more than %s\n", *interval+*grace)
				silentAlarmed = true
			}
			return true
		}
		return false
	}

	if *once {
		if check() {
			return fmt.Errorf("peer is silent or its chain is broken")
		}
		fmt.Printf("peer OK: verified through seq %d, within interval+grace\n", w.Next())
		return nil
	}

	fmt.Fprintf(os.Stderr, "watching peer chain %s every %s (interval %s, grace %s)\n", *chainFile, pollEvery, *interval, *grace)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		check()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// readChainFile parses every entry line from a peer's chain file. Only a
// trailing partial line (the peer may be mid-write) is tolerated; an
// unparseable INTERIOR line is reported as corruption rather than silently
// skipped, so tampering that mangles a line cannot hide by making the read
// return fewer entries.
func readChainFile(path string) ([]attest.Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var lines []string
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]attest.Entry, 0, len(lines))
	for i, line := range lines {
		e, perr := attest.ParseEntry([]byte(line))
		if perr != nil {
			if i == len(lines)-1 {
				break // tolerate a partial final line (mid-write)
			}
			return out, fmt.Errorf("corrupt entry at line %d: %w", i+1, perr)
		}
		out = append(out, e)
	}
	return out, nil
}

// ---- digest + helpers ------------------------------------------------------

func hostDigest(files []string, ima bool) map[string]any {
	d := map[string]any{
		"pid":  os.Getpid(),
		"time": time.Now().UTC().Format(time.RFC3339Nano),
	}
	if h, err := os.Hostname(); err == nil {
		d["host"] = h
	}
	if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		d["boot_id"] = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			d["uptime_s"] = f[0]
		}
	}
	if len(files) > 0 {
		fh := map[string]string{}
		for _, p := range files {
			fh[p] = hashFile(p)
		}
		d["files"] = fh
	}
	if ima {
		if lines, sum, ok := imaDigest(); ok {
			d["ima"] = map[string]any{"lines": lines, "sha256": sum}
		}
	}
	return d
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "missing"
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 64*1024)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// imaDigest summarizes the kernel's IMA runtime measurement log without
// retaining it: the count of measurement lines and a hash over the whole log.
func imaDigest() (int, string, bool) {
	const path = "/sys/kernel/security/ima/ascii_runtime_measurements"
	f, err := os.Open(path)
	if err != nil {
		return 0, "", false
	}
	defer f.Close()
	h := sha256.New()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		h.Write(sc.Bytes())
		h.Write([]byte{'\n'})
		n++
	}
	if sc.Err() != nil {
		return 0, "", false
	}
	return n, hex.EncodeToString(h.Sum(nil)), true
}

func loadSeed(path string) ([]byte, error) {
	var raw string
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	} else if env := os.Getenv("PERCH_BEACON_SEED"); env != "" {
		raw = env
	} else {
		return nil, errors.New("no seed: pass -seed-file or set PERCH_BEACON_SEED")
	}
	seed, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("seed is not valid hex: %w", err)
	}
	if len(seed) < attest.SeedLen {
		return nil, fmt.Errorf("seed must be at least %d bytes", attest.SeedLen)
	}
	return seed, nil
}

func loadEd25519Private(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("sign key is not valid hex: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 private key seed must be %d bytes", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadEd25519Public(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("public key is not valid hex: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 public key must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(pub), nil
}

type wireCheckpoint struct {
	Seq  uint64 `json:"seq"`
	Key  string `json:"key"`
	Prev string `json:"prev"`
}

func loadCheckpoint(path string) (attest.Checkpoint, bool, error) {
	if path == "" {
		return attest.Checkpoint{}, false, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return attest.Checkpoint{}, false, nil
	}
	if err != nil {
		return attest.Checkpoint{}, false, err
	}
	var w wireCheckpoint
	if err := json.Unmarshal(b, &w); err != nil {
		return attest.Checkpoint{}, false, err
	}
	key, err := hex.DecodeString(w.Key)
	if err != nil || len(key) != 32 {
		return attest.Checkpoint{}, false, errors.New("state file: bad key")
	}
	prev, err := hex.DecodeString(w.Prev)
	if err != nil || len(prev) != 32 {
		return attest.Checkpoint{}, false, errors.New("state file: bad prev")
	}
	cp := attest.Checkpoint{Seq: w.Seq}
	copy(cp.Key[:], key)
	copy(cp.Prev[:], prev)
	return cp, true, nil
}

func saveCheckpoint(path string, cp attest.Checkpoint) error {
	w := wireCheckpoint{Seq: cp.Seq, Key: hex.EncodeToString(cp.Key[:]), Prev: hex.EncodeToString(cp.Prev[:])}
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

func parseUintCSV(s string) ([]uint, error) {
	var out []uint
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid PCR index %q: %w", p, err)
		}
		out = append(out, uint(n))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PCR indexes given")
	}
	return out, nil
}

func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ch
		cancel()
	}()
	return ctx, cancel
}

// stdoutSink prints each entry as a JSON line; useful for piping to a verifier.
type stdoutSink struct{}

func (stdoutSink) Emit(_ context.Context, e attest.Entry) error {
	line, err := e.MarshalLine()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(line, '\n'))
	return err
}
func (stdoutSink) Close() error { return nil }
