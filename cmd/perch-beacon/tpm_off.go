//go:build !tpm

package main

import "fmt"

// newTPMState is the stub for builds without the tpm tag: -tpm is refused with a
// clear message rather than silently doing nothing. go-tpm is pulled in only by
// the tpm-tagged build, keeping the default binary pure-Go.
func newTPMState(device string, pcrs []uint) (add func(map[string]any) error, closeFn func() error, err error) {
	return nil, nil, fmt.Errorf("perch-beacon was built without TPM support; rebuild with: go build -tags tpm ./cmd/perch-beacon")
}
