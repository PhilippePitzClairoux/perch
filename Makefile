# perch build. Requires: go >= 1.25, clang, bpftool (for vmlinux.h), kernel BTF.
BIN        := bin/perch
BEACON     := bin/perch-beacon
BPF_SRC    := bpf/perch.bpf.c bpf/enforce.bpf.c bpf/common.h bpf/perch.h
GEN        := internal/probe/perch_x86_bpfel.go

.PHONY: install all build build-yara build-pure beacon beacon-tpm beacon-pi generate vmlinux run simulate test clean

all: build

# Default build: full feature set, including YARA (cgo + libyara-dev + pkg-config).
# cgo is required regardless of YARA: the embedded store is SQLite-backed
# (github.com/mattn/go-sqlite3), so CGO_ENABLED=0 would register no driver and
# the store would fail at runtime.
build: $(GEN)
	CGO_ENABLED=1 go build -tags yara -o $(BIN) ./cmd/perch

# Alias kept for compatibility; identical to the default build.
build-yara: build

# Install the binary, rules and configuration to the places perch uses.
install: build
	sudo ./scripts/install.sh

# Build without YARA, for hosts that lack libyara. YARA scanning is stubbed out;
# every other feature is identical. Still cgo-enabled because the SQLite store
# needs it — only the standalone beacon can build fully static (no cgo).
build-pure: $(GEN)
	CGO_ENABLED=1 go build -o $(BIN) ./cmd/perch

# The standalone dead-man's-switch heartbeat. Pure Go, no cgo, no eBPF (it does
# not link the SQLite store), so it builds fully static for any OS/arch — in
# particular ARM boards where the full sensor does not run.
beacon:
	CGO_ENABLED=0 go build -o $(BEACON) ./cmd/perch-beacon

# The beacon with TPM PCR-quote support (adds the go-tpm dependency, pure-Go).
# Only this target links go-tpm; the default beacon stays dependency-free.
beacon-tpm:
	CGO_ENABLED=0 go build -tags tpm -o $(BEACON) ./cmd/perch-beacon

# Cross-compile the beacon for every Raspberry Pi generation.
beacon-pi:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64            go build -o $(BEACON)-arm64 ./cmd/perch-beacon
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7      go build -o $(BEACON)-armv7 ./cmd/perch-beacon
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6      go build -o $(BEACON)-armv6 ./cmd/perch-beacon

# Scoped to the module's own packages (cmd/, internal/) rather than ./... so a
# third-party rule clone under sigma/ (e.g. a SigmaHQ checkout with dangling
# symlinks) can't break the package walk.
test:
	go test -tags yara ./cmd/... ./internal/...

# Regenerate the BPF object + Go bindings when the C sources change.
$(GEN): $(BPF_SRC) bpf/vmlinux.h
	cd internal/probe && go generate

generate:
	cd internal/probe && go generate

# Dump the running kernel's BTF as a C header for CO-RE.
vmlinux bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

run: build
	sudo ./$(BIN) run -config '' -rules rules -sigma sigma -yara rules/yara

simulate:
	./scripts/simulate.sh

clean:
	rm -rf bin internal/probe/perch_x86_bpfel.* internal/probe/enforce_x86_bpfel.*
