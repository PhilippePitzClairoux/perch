package timeline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
)

// pageVersion identifies the console's files. A tab stays open when perch is
// updated and restarted; by this it notices that it is outdated.
var pageVersion = func() string {
	h := sha256.New()
	fs.WalkDir(webFS, "web", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := webFS.ReadFile(p)
			h.Write(b)
		}
		return err
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}()

// pageHandler serves the console. The page names its script and style sheet
// with the version, so that no copy a browser kept is used with a newer page.
func pageHandler() http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))
	index, _ := webFS.ReadFile("web/index.html")
	for _, f := range []string{"app.js", "style.css"} {
		index = bytes.ReplaceAll(index, []byte(`"`+f+`"`), []byte(`"`+f+`?v=`+pageVersion+`"`))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			files.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(index)
	})
}
