//go:build !tpm

package main

import "fmt"

// newTPMState is the stub for builds without the tpm tag: -tpm is refused with a
// clear message rather than silently doing nothing. go-tpm is pulled in only by
// the tpm-tagged build, keeping the default binary pure-Go.
func newTPMState(device string, pcrs []uint) (add func(map[string]any) error, closeFn func() error, err error) {
	return nil, nil, fmt.Errorf("perch-beacon was built without TPM support; rebuild with: go build -tags tpm ./cmd/perch-beacon")
}

// presenceChecker is the no-tag quote checker: it cannot verify quotes (go-tpm
// is not linked), so it warns once that they are present and otherwise does
// nothing. It never fails verification on their account.
type presenceChecker struct{ warned bool }

func newQuoteChecker() quoteChecker { return &presenceChecker{} }

func (p *presenceChecker) check(block map[string]any) (string, error) {
	if p.warned {
		return "", nil
	}
	p.warned = true
	return "note: heartbeats carry TPM quotes, but this perch-beacon was built without TPM support — rebuild with 'make beacon-tpm' to verify them", nil
}
