package timeline

import (
	"os"
	"regexp"
	"testing"
	"unicode"
)

// Names of buttons start with a capital letter, everywhere.
func TestButtonNames(t *testing.T) {
	n := 0
	for file, exprs := range map[string][]string{
		"web/index.html": {`<button[^>]*>([^<]+)</button>`},
		"web/app.js":     {`el\("button", (?:null|"[^"]*"), "([^"]+)"`, `appButton\("([^"]+)"`},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range exprs {
			for _, m := range regexp.MustCompile(e).FindAllStringSubmatch(string(b), -1) {
				n++
				for _, r := range regexp.MustCompile(`\\u[0-9A-F]{4}`).ReplaceAllString(m[1], "") {
					if unicode.IsLetter(r) {
						if !unicode.IsUpper(r) {
							t.Errorf("%s: button %q", file, m[1])
						}
						break
					}
				}
			}
		}
	}
	if n < 50 {
		t.Errorf("only %d buttons found", n)
	}
}
