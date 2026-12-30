package network

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// certificate wraps the key of a device for TLS. Nobody looks at anything but
// the key, so it is made anew each time.
func certificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: idOf(publicKey(key))},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// peerKey returns the key of the other side. TLS has made sure that it holds
// the private key too.
func peerKey(cs *tls.ConnectionState) []byte {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	k, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return k
}

var errStranger = errors.New("the other side is not the device it should be")

// tlsConfig is for both sides. Certificates are not checked for a name or an
// issuer, but accept has to know the key of the other side.
func tlsConfig(key ed25519.PrivateKey, accept func(peer []byte) bool) (*tls.Config, error) {
	cert, err := certificate(key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAnyClientCert, InsecureSkipVerify: true, // see VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if k := peerKey(&cs); k == nil || !accept(k) {
				return errStranger
			}
			return nil
		},
	}, nil
}

func isKey(want []byte) func([]byte) bool {
	return func(k []byte) bool { return bytes.Equal(k, want) }
}
