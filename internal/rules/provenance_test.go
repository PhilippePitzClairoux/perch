package rules

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRule(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRuleProvenanceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "id: A\nname: a\nseverity: low\nevent: exec\ndetection:\n  c: {name: x}\n  condition: c\n")
	writeRule(t, dir, "b.yaml", "id: B\nname: b\nseverity: low\nevent: exec\ndetection:\n  c: {name: y}\n  condition: c\n")

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sm, err := SignRules([]string{dir}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(sm.Manifest.Files) != 2 {
		t.Fatalf("manifest should cover 2 files, got %d", len(sm.Manifest.Files))
	}

	// Genuine pack verifies.
	if err := VerifyRules([]string{dir}, pub, sm); err != nil {
		t.Fatalf("genuine pack should verify: %v", err)
	}

	// A changed rule file fails closed.
	writeRule(t, dir, "a.yml", "id: A\nname: a-TAMPERED\nseverity: critical\nevent: exec\ndetection:\n  c: {name: x}\n  condition: c\n")
	if err := VerifyRules([]string{dir}, pub, sm); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("changed file should fail with 'changed', got %v", err)
	}
}

func TestRuleProvenancePlantedAndMissing(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "id: A\nname: a\nseverity: low\nevent: exec\ndetection:\n  c: {name: x}\n  condition: c\n")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sm, _ := SignRules([]string{dir}, priv)

	// Plant an extra rule file not in the manifest.
	writeRule(t, dir, "evil.yml", "id: EVIL\nname: evil\nseverity: low\nevent: exec\ndetection:\n  c: {name: z}\n  condition: c\n")
	if err := VerifyRules([]string{dir}, pub, sm); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("planted rule should fail with 'unexpected', got %v", err)
	}

	// Remove the planted file and the genuine one: missing is caught.
	os.Remove(filepath.Join(dir, "evil.yml"))
	os.Remove(filepath.Join(dir, "a.yml"))
	if err := VerifyRules([]string{dir}, pub, sm); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing file should fail with 'missing', got %v", err)
	}
}

func TestRuleProvenanceWrongKey(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "id: A\nname: a\nseverity: low\nevent: exec\ndetection:\n  c: {name: x}\n  condition: c\n")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	sm, _ := SignRules([]string{dir}, priv)

	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyRules([]string{dir}, otherPub, sm); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("wrong key should fail signature check, got %v", err)
	}
}
