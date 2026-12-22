package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/perch/perch/internal/attest"
	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
)

const defaultStateDir = "/var/lib/perch"

// ruleFlags are shared by run and mitre.
type ruleFlags struct {
	ruleFiles    *string
	sigmaFiles   *string
	sigmaAll     *bool
	sigmaMinSev  *string
	noBuiltin    *bool
	rulesPubkey  *string
	rulesManifst *string
}

func addRuleFlags(fs *flag.FlagSet) *ruleFlags {
	return &ruleFlags{
		ruleFiles:    fs.String("rules", "", "YAML rule files or directories (comma separated)"),
		sigmaFiles:   fs.String("sigma", "", "Sigma rule files or directories (comma separated); unsupported rules are skipped"),
		sigmaAll:     fs.Bool("sigma-all-statuses", false, "also import deprecated/unsupported Sigma rules"),
		sigmaMinSev:  fs.String("sigma-min-severity", "low", "skip Sigma rules below this level"),
		noBuiltin:    fs.Bool("no-builtin", false, "disable the built-in Go rules"),
		rulesPubkey:  fs.String("rules-pubkey", "", "verify -rules against a signed manifest using this ed25519 public-key file before loading (off by default; fails closed on any mismatch — see 'perch rules sign')"),
		rulesManifst: fs.String("rules-manifest", "", "signed manifest to verify with -rules-pubkey (default <rules-dir>/manifest.sig)"),
	}
}

// verifyRuleProvenance checks the rule paths against a signed manifest before
// they are loaded, using the ed25519 public key in pubkeyFile. manifestPath may
// be empty, in which case it defaults to <first-rules-dir>/manifest.sig.
func verifyRuleProvenance(paths []string, pubkeyFile, manifestPath string) error {
	keyData, err := os.ReadFile(pubkeyFile)
	if err != nil {
		return fmt.Errorf("rules-pubkey: %w", err)
	}
	pub, err := rules.ParsePublicKey(string(keyData))
	if err != nil {
		return err
	}
	if manifestPath == "" {
		base := paths[0]
		if st, err := os.Stat(base); err == nil && !st.IsDir() {
			base = filepath.Dir(base)
		}
		manifestPath = filepath.Join(base, "manifest.sig")
	}
	sm, err := rules.LoadSignedManifest(manifestPath)
	if err != nil {
		return fmt.Errorf("rules-pubkey set but manifest unreadable: %w", err)
	}
	if err := rules.VerifyRules(paths, pub, sm); err != nil {
		return err
	}
	return nil
}

// load reads YAML and Sigma rules into one set.
func (f *ruleFlags) load() (*rules.Set, error) {
	set := &rules.Set{}
	if paths := splitList(*f.ruleFiles); len(paths) > 0 {
		if *f.rulesPubkey != "" {
			if err := verifyRuleProvenance(paths, *f.rulesPubkey, *f.rulesManifst); err != nil {
				return nil, err
			}
		}
		s, err := rules.Load(paths)
		if err != nil {
			return nil, fmt.Errorf("loading rules:\n%w", err)
		}
		set = s
	}
	if paths := splitList(*f.sigmaFiles); len(paths) > 0 {
		min, err := detect.ParseSeverity(*f.sigmaMinSev)
		if err != nil {
			return nil, err
		}
		s, err := rules.LoadSigma(paths, rules.SigmaOptions{AllStatuses: *f.sigmaAll, MinSeverity: min})
		if err != nil {
			return nil, fmt.Errorf("loading Sigma rules:\n%w", err)
		}
		if err := set.Merge(s); err != nil {
			return nil, err
		}
	}
	if !*f.noBuiltin {
		builtin := map[string]bool{}
		for _, r := range detect.DefaultRules() {
			builtin[strings.ToUpper(r.Meta().ID)] = true
		}
		for _, r := range set.Rules {
			if builtin[strings.ToUpper(r.Meta().ID)] {
				return nil, fmt.Errorf("%s: rule id %s collides with a built-in rule (rename it, or use -no-builtin)", r.File, r.Meta().ID)
			}
		}
	}
	return set, nil
}

func (f *ruleFlags) paths() []string {
	return append(splitList(*f.ruleFiles), splitList(*f.sigmaFiles)...)
}

// intelFlags configure threat-intel sources.
type intelFlags struct {
	files   *string
	urls    *string
	otxKey  *string
	otxDays *int
	refresh *time.Duration
}

func addIntelFlags(fs *flag.FlagSet) *intelFlags {
	return &intelFlags{
		files:   fs.String("intel", "", "IoC files or directories: STIX 2.1, MISP JSON, OTX pulse JSON, or text/CSV lists (comma separated)"),
		urls:    fs.String("intel-url", "", "IoC feed URLs to download and refresh (comma separated)"),
		otxKey:  fs.String("otx-key-file", "", "file holding an AlienVault OTX API key (or set OTX_API_KEY)"),
		otxDays: fs.Int("otx-days", 90, "first OTX sync fetches pulses modified in the last N days"),
		refresh: fs.Duration("intel-refresh", time.Hour, "how often to refresh remote feeds"),
	}
}

func (f *intelFlags) config(stateDir string) (intel.Config, error) {
	cfg := intel.Config{
		Files: splitList(*f.files), URLs: splitList(*f.urls), OTXDays: *f.otxDays,
		CacheDir: filepath.Join(stateDir, "intel"), OTXKey: os.Getenv("OTX_API_KEY"),
	}
	if *f.otxKey != "" {
		data, err := os.ReadFile(*f.otxKey)
		if err != nil {
			return cfg, err
		}
		cfg.OTXKey = strings.TrimSpace(string(data))
	}
	return cfg, nil
}

// loadYara compiles YARA files plus feed-distributed rules. Feed rules
// are only used when YARA support is compiled in.
func loadYara(paths []string, feed []intel.YaraRule) (*scan.Yara, error) {
	if !scan.YaraSupported {
		if len(paths) > 0 {
			return nil, errors.New("YARA support not compiled in: this is a pure-Go build (make build-pure); use the default build (make build / -tags yara, needs libyara-dev) for YARA")
		}
		return nil, nil
	}
	return scan.LoadYara(paths, feed)
}

// loadClam loads ClamAV hash-signature databases from the given files/dirs.
// It returns (nil, nil) when no paths are given.
func loadClam(paths []string) (*clamav.DB, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	db, err := clamav.Load(paths...)
	if err != nil {
		return nil, fmt.Errorf("load ClamAV signatures: %w", err)
	}
	return db, nil
}

// allMetas lists every rule that can fire, for listings and coverage.
func allMetas(engine *detect.Engine, rateLimit float64) []detect.Meta {
	var out []detect.Meta
	for _, r := range engine.Rules() {
		out = append(out, r.Meta())
	}
	out = append(out, scan.Metas()...)
	for _, m := range integrity.Metas() {
		if !containsID(out, m.ID) {
			out = append(out, m)
		}
	}
	for _, m := range attest.Metas() {
		if !containsID(out, m.ID) {
			out = append(out, m)
		}
	}
	if rateLimit > 0 {
		out = append(out, detect.SyscallFloodMeta)
	}
	return out
}

func containsID(ms []detect.Meta, id string) bool {
	for _, m := range ms {
		if m.ID == id {
			return true
		}
	}
	return false
}

// parseSub parses "SUB [args/flags...]" or "[flags] SUB [args/flags...]",
// accepting flags anywhere. It returns the subcommand (def if none) and the
// positional arguments after it.
func parseSub(fs *flag.FlagSet, args []string, def string) (string, []string) {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) == 0 {
		return def, nil
	}
	return pos[0], pos[1:]
}
