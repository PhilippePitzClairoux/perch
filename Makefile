# philonitor build. Requires: go >= 1.25, clang, bpftool (for vmlinux.h), kernel BTF.
BIN      := bin/philonitor
BPF_SRC  := bpf/philonitor.bpf.c bpf/enforce.bpf.c bpf/common.h bpf/philonitor.h
GEN      := internal/probe/philonitor_x86_bpfel.go

.PHONY: all build build-yara generate vmlinux run simulate test clean

all: build

build: $(GEN)
	go build -o $(BIN) ./cmd/philonitor

# With YARA support (cgo + libyara-dev + pkg-config).
build-yara: $(GEN)
	go build -tags yara -o $(BIN) ./cmd/philonitor

test:
	go test ./...
	go test -tags yara ./internal/scan

# Regenerate the BPF object + Go bindings when the C sources change.
$(GEN): $(BPF_SRC) bpf/vmlinux.h
	cd internal/probe && go generate

generate:
	cd internal/probe && go generate

# Dump the running kernel's BTF as a C header for CO-RE.
vmlinux bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

run: build
	sudo ./$(BIN) -rules rules

simulate:
	./scripts/simulate.sh

clean:
	rm -rf bin internal/probe/philonitor_x86_bpfel.* internal/probe/enforce_x86_bpfel.*
