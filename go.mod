module github.com/perch/perch

go 1.25.0

require (
	github.com/cilium/ebpf v0.22.0
	golang.org/x/sys v0.43.0
	gopkg.in/yaml.v3 v3.0.1
)

require github.com/hillu/go-yara/v4 v4.3.4

require (
	github.com/google/go-tpm v0.9.8
	github.com/mattn/go-sqlite3 v1.14.55
	golang.org/x/net v0.48.0
)

tool github.com/cilium/ebpf/cmd/bpf2go
