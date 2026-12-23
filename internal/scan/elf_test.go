package scan

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestOverlay(t *testing.T) {
	image, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Skip(err)
	}
	secret := make([]byte, 64<<10)
	rand.Read(secret)
	for _, tc := range []struct {
		name  string
		extra []byte
		want  string
	}{
		{"plain", nil, ""},
		{"padded", make([]byte, 3<<20), "PADDED_EXECUTABLE"},
		{"padded with letters", bytes.Repeat([]byte("A"), 3<<20), "PADDED_EXECUTABLE"},
		{"little padding", make([]byte, 8<<10), ""},
		{"payload", secret, "EMBEDDED_PAYLOAD"},
	} {
		path := filepath.Join(t.TempDir(), "x")
		if err := os.WriteFile(path, append(bytes.Clone(image), tc.extra...), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		size := int64(len(image) + len(tc.extra))
		traits := imageTraits(f, size)
		f.Close()
		got := ""
		for _, a := range Findings(Result{Path: path, Reason: "exec", Traits: traits}) {
			got += a.Meta.ID
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q (overlay %d)", tc.name, got, tc.want, traits.Overlay)
		}
	}
}
