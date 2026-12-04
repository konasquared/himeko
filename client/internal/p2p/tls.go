// Package p2p implements the Himeko v0.1 peer-to-peer QUIC + mTLS transport,
// deadlock-free session startup, and bidirectional chat session API.
package p2p

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"

	"himeko/client/internal/wire"
)

// GenerateSelfSignedCert generates an X.509 v3 self-signed certificate wrapping
// the given Ed25519 identity private key (§3.1).
func GenerateSelfSignedCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return tls.Certificate{}, fmt.Errorf("p2p: invalid ed25519 private key length %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "himeko-peer"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(100 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

// ExtractEd25519PubKey extracts the raw 32-byte Ed25519 SubjectPublicKeyInfo key
// from cert, ignoring certificate validity dates (§3.1).
func ExtractEd25519PubKey(cert *x509.Certificate) (ed25519.PublicKey, error) {
	if cert == nil {
		return nil, errors.New("p2p: nil certificate")
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("p2p: certificate does not contain an Ed25519 public key")
	}
	out := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(out, pub)
	return out, nil
}

func extractPeerPubKeyFromRawCerts(rawCerts [][]byte) (ed25519.PublicKey, error) {
	if len(rawCerts) == 0 {
		return nil, errors.New("p2p: peer presented no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, fmt.Errorf("p2p: parse peer certificate: %w", err)
	}
	// Explicitly ignore cert.NotBefore and cert.NotAfter per §3.1.
	return ExtractEd25519PubKey(cert)
}

func buildClientTLSConfig(localCert tls.Certificate, expectedPeer ed25519.PublicKey) *tls.Config {
	expectedCopy := append(ed25519.PublicKey(nil), expectedPeer...)
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{wire.ALPN},
		Certificates:           []tls.Certificate{localCert},
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			got, err := extractPeerPubKeyFromRawCerts(rawCerts)
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare(got, expectedCopy) != 1 {
				return errors.New("p2p: peer public key mismatch")
			}
			return nil
		},
	}
}

func buildServerTLSConfig(localCert tls.Certificate, authorizer PeerAuthorizer) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{wire.ALPN},
		Certificates:           []tls.Certificate{localCert},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			got, err := extractPeerPubKeyFromRawCerts(rawCerts)
			if err != nil {
				return err
			}
			if authorizer == nil || !authorizer(got) {
				return errors.New("p2p: unauthorized peer public key")
			}
			return nil
		},
	}
}
