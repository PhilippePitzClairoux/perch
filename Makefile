# perch build. Requires: go >= 1.25, clang, bpftool (for vmlinux.h), kernel BTF.
BIN      := bin/perch
BPF_SRC  := bpf/perch.bpf.c bpf/enforce.bpf.c bpf/common.h bpf/perch.h
GEN      := internal/probe/perch_x86_bpfel.go

.PHONY: all build build-yara build-pure generate vmlinux run simulate test clean

all: build

# Default build: full feature set, including YARA (cgo + libyara-dev + pkg-config).
build: $(GEN)
	CGO_ENABLED=1 go build -tags yara -o $(BIN) ./cmd/perch

# Alias kept for compatibility; identical to the default build.
build-yara: build

# Dependency-free build without YARA (pure Go, no cgo), for hosts that lack
# libyara. Every other feature is identical; only YARA scanning is stubbed out.
build-pure: $(GEN)
	CGO_ENABLED=0 go build -o $(BIN) ./cmd/perch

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
	sudo ./$(BIN) run -rules rules -sigma sigma -yara rules/yara

simulate:
	./scripts/simulate.sh

clean:
	rm -rf bin internal/probe/perch_x86_bpfel.* internal/probe/enforce_x86_bpfel.*
