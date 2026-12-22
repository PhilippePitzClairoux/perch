package deps

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDockerfileFrom(t *testing.T) {
	df := []byte(`
# a multi-stage build
FROM --platform=linux/amd64 golang:1.22 AS builder
RUN go build ./...
FROM builder AS test
FROM gcr.io/distroless/base-debian12
FROM scratch
FROM ${BASE_IMAGE}
FROM debian:13
`)
	got := parseDockerfileFrom(df)
	want := []string{"golang:1.22", "gcr.io/distroless/base-debian12", "debian:13"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("from[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestScanComposeFiles(t *testing.T) {
	dir := t.TempDir()
	// A build context with a Dockerfile and a service dir layout.
	svcDir := filepath.Join(dir, "api")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(svcDir, "Dockerfile"), []byte("FROM python:3.11-slim\nCOPY . /app\n"), 0o644)
	compose := `services:
  web:
    image: nginx:1.25
  api:
    build: ./api
  worker:
    build:
      context: ./api
      dockerfile: Dockerfile
`
	os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(compose), 0o644)

	files, err := ScanComposeFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || len(files[0].Services) != 3 {
		t.Fatalf("expected 1 file / 3 services, got %+v", files)
	}
	byName := map[string]ComposeService{}
	for _, s := range files[0].Services {
		byName[s.Name] = s
	}
	if byName["web"].Image != "nginx:1.25" {
		t.Errorf("web image: %q", byName["web"].Image)
	}
	api := byName["api"]
	if api.BuildContext != filepath.Clean(svcDir) {
		t.Errorf("api build context: %q want %q", api.BuildContext, svcDir)
	}
	if len(api.BaseImages) != 1 || api.BaseImages[0] != "python:3.11-slim" {
		t.Errorf("api base images: %v", api.BaseImages)
	}
	// Long-form build: resolves the same way.
	if byName["worker"].BuildContext != filepath.Clean(svcDir) {
		t.Errorf("worker build context: %q", byName["worker"].BuildContext)
	}
}

func TestScanComposeIntegration(t *testing.T) {
	// A compose dir with a build context carrying a vulnerable requirements.txt,
	// plus an image: reference resolved by a fake extractor.
	dir := t.TempDir()
	ctxDir := filepath.Join(dir, "app")
	os.MkdirAll(ctxDir, 0o755)
	os.WriteFile(filepath.Join(ctxDir, "requirements.txt"), []byte("django==2.2.0\n"), 0o644)
	os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte("FROM python:3.11\n"), 0o644)
	compose := `services:
  web:
    image: myrepo/web:1.0
  app:
    build: ./app
`
	os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(compose), 0o644)

	idx := &OSVIndex{Entries: map[string][]OSVEntry{
		osvKey("PyPI", "django"):     {{ID: "CVE-DJ", Severity: "critical", Ranges: []OSVInterval{{Introduced: "0", Fixed: "2.2.1"}}}},
		osvKey("Debian:13", "zlib1g"): {{ID: "CVE-ZLIB", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "1.3"}}}},
	}}
	// Fake extractor: the web image is "local" (returns a zlib package), the
	// python base image is "absent" (errors).
	extract := func(ref string) ([]pkgRef, error) {
		switch ref {
		case "myrepo/web:1.0":
			return []pkgRef{{eco: "Debian:13", name: "zlib1g", version: "1.2.11"}}, nil
		default:
			return nil, errors.New("no such image")
		}
	}
	reports := scanCompose(context.Background(), idx, dir, extract)

	var buildDeps, webImg, pyImg *TargetReport
	for i := range reports {
		switch {
		case strings.Contains(reports[i].Target, "build-deps"):
			buildDeps = &reports[i]
		case strings.Contains(reports[i].Target, "myrepo/web:1.0"):
			webImg = &reports[i]
		case strings.Contains(reports[i].Target, "python:3.11"):
			pyImg = &reports[i]
		}
	}
	if buildDeps == nil || len(buildDeps.Vulns) != 1 || buildDeps.Vulns[0].ID != "CVE-DJ" {
		t.Fatalf("build-deps target wrong: %+v", buildDeps)
	}
	if webImg == nil || len(webImg.Vulns) != 1 || webImg.Vulns[0].ID != "CVE-ZLIB" {
		t.Fatalf("web image target wrong: %+v", webImg)
	}
	if pyImg == nil || pyImg.Err == "" {
		t.Fatalf("python base image should be noted as not-local: %+v", pyImg)
	}
}
