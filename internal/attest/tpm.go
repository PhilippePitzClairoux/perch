//go:build tpm

// Package attest's TPM support is compiled only with the "tpm" build tag. It is
// the one deliberate dependency exception to perch's pure-Go/minimal-dep ethos
// (github.com/google/go-tpm), justified because a TPM quote is the only
// integrity signal a ring-0 adversary on the monitored host cannot forge: the
// signing key never leaves the TPM. The default build never imports go-tpm.
package attest

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func bigFromBytes(b []byte) *big.Int { return new(big.Int).SetBytes(b) }

func bytesEqualCT(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// ErrTPMQuote is returned when a TPM quote fails to verify.
var ErrTPMQuote = errors.New("attest: TPM quote verification failed")

// akTemplate is the attestation-key template: an ECC NIST-P256 restricted
// signing key, fixed to this TPM and parent, with a fixed ECDSA/SHA-256 scheme.
// A fixed template under a fixed hierarchy yields the same key every boot, so
// the verifier can pin it.
var akTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		Restricted:          true,
		SignEncrypt:         true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
		Scheme: tpm2.TPMTECCScheme{
			Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{
				HashAlg: tpm2.TPMAlgSHA256,
			}),
		},
		CurveID: tpm2.TPMECCNistP256,
		KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
	}),
	Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 0)},
		Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 0)},
	}),
}

// TPMQuote is a self-contained, offline-verifiable PCR quote: the signed
// TPMS_ATTEST blob, its signature, and the attestation-key public area. All
// fields are raw TPM wire bytes so the struct is pure data (no go-tpm types),
// letting it ride in a heartbeat payload and be checked later by VerifyQuote.
type TPMQuote struct {
	AKPub  []byte `json:"ak_pub"` // TPM2B_PUBLIC of the attestation key
	Attest []byte `json:"attest"` // signed TPMS_ATTEST
	SigR   []byte `json:"sig_r"`
	SigS   []byte `json:"sig_s"`
}

// AKFingerprint is the SHA-256 of the attestation-key public area, suitable for
// pinning (TOFU) and for a compact log line.
func (q TPMQuote) AKFingerprint() string {
	s := sha256.Sum256(q.AKPub)
	return hex.EncodeToString(s[:])
}

// TPMQuoter holds an open TPM and a loaded attestation key.
type TPMQuoter struct {
	tpm    transport.TPM
	closer func() error
	ak     tpm2.TPMHandle
	akName tpm2.TPM2BName
	akPub  tpm2.TPM2BPublic
}

// OpenTPMQuoter opens the TPM at path and creates the attestation key. path may
// be a resource-manager device (e.g. /dev/tpmrm0) or a Unix socket that speaks
// the raw TPM command protocol (e.g. an swtpm "unixio" server), which is how
// many VMs and containers expose a vTPM.
func OpenTPMQuoter(path string) (*TPMQuoter, error) {
	if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		conn, derr := net.Dial("unix", path)
		if derr != nil {
			return nil, fmt.Errorf("attest: dialing TPM socket %s: %w", path, derr)
		}
		q, qerr := newQuoter(transport.FromReadWriter(conn))
		if qerr != nil {
			conn.Close()
			return nil, qerr
		}
		q.closer = conn.Close
		return q, nil
	}
	rwc, err := transport.OpenTPM(path)
	if err != nil {
		return nil, fmt.Errorf("attest: opening TPM %s: %w", path, err)
	}
	q, err := newQuoter(rwc)
	if err != nil {
		rwc.Close()
		return nil, err
	}
	q.closer = rwc.Close
	return q, nil
}

// newQuoter creates the attestation key on an already-open transport. It is the
// seam the tests drive with a software TPM.
func newQuoter(tpm transport.TPM) (*TPMQuoter, error) {
	cp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(akTemplate),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("attest: creating attestation key: %w", err)
	}
	return &TPMQuoter{
		tpm:    tpm,
		ak:     cp.ObjectHandle,
		akName: cp.Name,
		akPub:  cp.OutPublic,
	}, nil
}

// AKPublic returns the attestation key's public area as TPM wire bytes.
func (q *TPMQuoter) AKPublic() []byte { return q.akPub.Bytes() }

// Quote signs the selected PCR bank (SHA-256) over the caller's nonce, binding
// the quote to a fresh challenge so it cannot be replayed.
func (q *TPMQuoter) Quote(nonce []byte, pcrs []uint) (*TPMQuote, error) {
	sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash:      tpm2.TPMAlgSHA256,
		PCRSelect: tpm2.PCClientCompatible.PCRs(pcrs...),
	}}}
	rsp, err := tpm2.Quote{
		SignHandle: tpm2.AuthHandle{
			Handle: q.ak,
			Name:   q.akName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect:      sel,
	}.Execute(q.tpm)
	if err != nil {
		return nil, fmt.Errorf("attest: TPM2_Quote: %w", err)
	}
	ecdsaSig, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("attest: quote signature is not ECDSA: %w", err)
	}
	return &TPMQuote{
		AKPub:  q.akPub.Bytes(),
		Attest: rsp.Quoted.Bytes(),
		SigR:   ecdsaSig.SignatureR.Buffer,
		SigS:   ecdsaSig.SignatureS.Buffer,
	}, nil
}

// Close flushes the attestation key and closes the TPM.
func (q *TPMQuoter) Close() error {
	if q.ak != 0 {
		_, _ = tpm2.FlushContext{FlushHandle: q.ak}.Execute(q.tpm)
	}
	if q.closer != nil {
		return q.closer()
	}
	return nil
}

// VerifyQuote checks a quote offline against a pinned attestation-key public
// area and the nonce that was challenged, and returns the attested PCR digest.
// It needs no TPM. A caller pins the PCR digest on first sight (TOFU) and
// alarms when it later changes.
func VerifyQuote(q *TPMQuote, nonce []byte) (pcrDigest []byte, err error) {
	pub, err := recoverECDSAPub(q.AKPub)
	if err != nil {
		return nil, err
	}
	// The signature is over SHA-256 of the raw TPMS_ATTEST bytes.
	h := sha256.Sum256(q.Attest)
	r := bigFromBytes(q.SigR)
	s := bigFromBytes(q.SigS)
	if !ecdsa.Verify(pub, h[:], r, s) {
		return nil, fmt.Errorf("%w: bad signature", ErrTPMQuote)
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](q.Attest)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed attest: %v", ErrTPMQuote, err)
	}
	if !bytesEqualCT(attest.ExtraData.Buffer, nonce) {
		return nil, fmt.Errorf("%w: nonce mismatch (possible replay)", ErrTPMQuote)
	}
	qi, err := attest.Attested.Quote()
	if err != nil {
		return nil, fmt.Errorf("%w: not a quote: %v", ErrTPMQuote, err)
	}
	return qi.PCRDigest.Buffer, nil
}

func recoverECDSAPub(akPubBytes []byte) (*ecdsa.PublicKey, error) {
	// AKPublic() returns q.akPub.Bytes(), i.e. the inner TPMT_PUBLIC without the
	// TPM2B size prefix, so parse it as TPMTPublic.
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](akPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed AK public: %v", ErrTPMQuote, err)
	}
	parms, err := pub.Parameters.ECCDetail()
	if err != nil {
		return nil, fmt.Errorf("%w: AK is not ECC: %v", ErrTPMQuote, err)
	}
	point, err := pub.Unique.ECC()
	if err != nil {
		return nil, fmt.Errorf("%w: AK point: %v", ErrTPMQuote, err)
	}
	return tpm2.ECDSAPub(parms, point)
}
