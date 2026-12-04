// Package crypto implements Himeko v0.1 identity keys, canonical signing,
// safety numbers, normalization helpers, and Ed25519 X.509 mTLS certificates.
package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// NonceSize is the raw byte length of directory challenges.
	NonceSize = 32

	// Protocol domain separation strings (§1.2, §1.3, §2).
	DomainRegister      = "himeko-register-v0.1"
	DomainWSAuth        = "himeko-ws-auth-v0.1"
	DomainKeyRotate     = "himeko-key-rotate-v0.1"
	DomainContactReq    = "himeko-contact-req-v0.1"
	DomainContactAccept = "himeko-contact-accept-v0.1"
	DomainOffer         = "himeko-offer-v0.1"
	DomainAnswer        = "himeko-answer-v0.1"
	DomainReject        = "himeko-reject-v0.1"
	DomainSafetyNumber  = "himeko-safety-number-v0.1"
)

var (
	ErrInvalidPublicKey  = errors.New("crypto: invalid Ed25519 public key")
	ErrInvalidPrivateKey = errors.New("crypto: invalid Ed25519 private key")
	ErrInvalidNonce      = errors.New("crypto: invalid 32-byte nonce")
	ErrInvalidUsername   = errors.New("crypto: invalid username")
	ErrInvalidOrigin     = errors.New("crypto: invalid directory origin")
	ErrInvalidCert       = errors.New("crypto: certificate does not contain an Ed25519 public key")
)

// Candidate represents an ICE candidate in signaling payloads (§2.6).
// Defined here so directory and app packages do not need to import internal/ice.
type Candidate struct {
	Kind       string `json:"kind"`
	IP         string `json:"ip"`
	Port       uint16 `json:"port"`
	Priority   uint32 `json:"priority"`
	Foundation string `json:"foundation"`
}

// GenerateKeypair generates a new Ed25519 identity keypair.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodeBase64 encodes raw bytes as standard base64 with '=' padding.
func EncodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// DecodeBase64 decodes standard base64 with '=' padding (strictly rejecting
// non-zero trailing bits or unpadded input).
func DecodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.Strict().DecodeString(s)
}

// DecodePublicKeyBase64 decodes a base64-encoded 32-byte Ed25519 public key.
func DecodePublicKeyBase64(s string) (ed25519.PublicKey, error) {
	b, err := DecodeBase64(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidPublicKey, len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// NormalizeUsername validates and lowercases a Himeko username (§1.1):
// 3–32 ASCII characters matching ^[a-z0-9._-]+$.
func NormalizeUsername(u string) (string, error) {
	if len(u) < 3 || len(u) > 32 {
		return "", ErrInvalidUsername
	}
	lower := strings.ToLower(u)
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '.' || c == '_' || c == '-'
		if !isAlpha && !isDigit && !isPunct {
			return "", ErrInvalidUsername
		}
	}
	return lower, nil
}

// NormalizeOrigin normalizes a directory server origin to
// scheme://lowercase-host[:non-default-port] with no trailing slash (§1.2).
func NormalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidOrigin, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidOrigin, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: origin must not contain credentials, query, or fragment", ErrInvalidOrigin)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("%w: origin must not contain a path %q", ErrInvalidOrigin, u.Path)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("%w: missing host", ErrInvalidOrigin)
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("%w: invalid port %q", ErrInvalidOrigin, port)
		}
		port = strconv.Itoa(p)
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			port = ""
		}
	}
	var hostPort string
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	} else {
		hostPort = host
	}
	return scheme + "://" + hostPort, nil
}

// LP encodes a field with a 4-byte big-endian length prefix: uint32_be(len(b)) || b.
func LP(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

// SignInput concatenates length-prefixed fields: LP(f_1) || ... || LP(f_n).
func SignInput(fields ...[]byte) []byte {
	total := 0
	for _, f := range fields {
		total += 4 + len(f)
	}
	out := make([]byte, 0, total)
	for _, f := range fields {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(f)))
		out = append(out, hdr[:]...)
		out = append(out, f...)
	}
	return out
}

// EncodeCandidates encodes a slice of ICE candidates into the canonical CAND_ENC
// byte buffer (§2.6). Inside CAND_ENC, port (2B) and priority (4B) are fixed-width
// big-endian without LP; the full CAND_ENC buffer is wrapped in LP(...) by SignInput.
func EncodeCandidates(candidates []Candidate) []byte {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(candidates)))
	buf.Write(hdr[:])
	for _, c := range candidates {
		buf.Write(LP([]byte(c.Kind)))
		buf.Write(LP([]byte(c.IP)))
		var portBuf [2]byte
		binary.BigEndian.PutUint16(portBuf[:], c.Port)
		buf.Write(portBuf[:])
		var prioBuf [4]byte
		binary.BigEndian.PutUint32(prioBuf[:], c.Priority)
		buf.Write(prioBuf[:])
		buf.Write(LP([]byte(c.Foundation)))
	}
	return buf.Bytes()
}

func uint64BE(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func signBytes(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	return ed25519.Sign(priv, msg), nil
}

func verifyBytes(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

func buildAuthInput(domain, origin, username string, pubKey, nonce []byte) ([]byte, error) {
	normOrigin, err := NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	normUser, err := NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	if len(nonce) != NonceSize {
		return nil, ErrInvalidNonce
	}
	return SignInput(
		[]byte(domain),
		[]byte(normOrigin),
		[]byte(normUser),
		pubKey,
		nonce,
	), nil
}

// SignInputRegister builds the canonical signing input for POST /register (§2.1).
func SignInputRegister(origin, username string, pubKey, nonce []byte) ([]byte, error) {
	return buildAuthInput(DomainRegister, origin, username, pubKey, nonce)
}

// SignRegister signs a registration challenge (§2.1).
func SignRegister(priv ed25519.PrivateKey, origin, username string, pubKey, nonce []byte) ([]byte, error) {
	msg, err := SignInputRegister(origin, username, pubKey, nonce)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyRegister verifies a registration signature (§2.1).
func VerifyRegister(pub ed25519.PublicKey, origin, username string, pubKey, nonce, sig []byte) bool {
	msg, err := SignInputRegister(origin, username, pubKey, nonce)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

// SignInputWSAuth builds the canonical signing input for WSS auth_response (§2.4).
func SignInputWSAuth(origin, username string, pubKey, nonce []byte) ([]byte, error) {
	return buildAuthInput(DomainWSAuth, origin, username, pubKey, nonce)
}

// SignWSAuth signs a WebSocket auth_challenge (§2.4).
func SignWSAuth(priv ed25519.PrivateKey, origin, username string, pubKey, nonce []byte) ([]byte, error) {
	msg, err := SignInputWSAuth(origin, username, pubKey, nonce)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyWSAuth verifies a WebSocket auth_response signature (§2.4).
func VerifyWSAuth(pub ed25519.PublicKey, origin, username string, pubKey, nonce, sig []byte) bool {
	msg, err := SignInputWSAuth(origin, username, pubKey, nonce)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

// SignInputKeyRotate builds the canonical signing input for key rotation (§1.3).
func SignInputKeyRotate(origin, username string, oldPub, newPub []byte, timestamp uint64) ([]byte, error) {
	normOrigin, err := NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	normUser, err := NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if len(oldPub) != ed25519.PublicKeySize || len(newPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return SignInput(
		[]byte(DomainKeyRotate),
		[]byte(normOrigin),
		[]byte(normUser),
		oldPub,
		newPub,
		uint64BE(timestamp),
	), nil
}

// SignKeyRotate produces both sig_old and sig_new for a key rotation statement (§1.3).
func SignKeyRotate(oldPriv, newPriv ed25519.PrivateKey, origin, username string, timestamp uint64) (sigOld, sigNew []byte, err error) {
	if len(oldPriv) != ed25519.PrivateKeySize || len(newPriv) != ed25519.PrivateKeySize {
		return nil, nil, ErrInvalidPrivateKey
	}
	oldPub := oldPriv.Public().(ed25519.PublicKey)
	newPub := newPriv.Public().(ed25519.PublicKey)
	msg, err := SignInputKeyRotate(origin, username, oldPub, newPub, timestamp)
	if err != nil {
		return nil, nil, err
	}
	return ed25519.Sign(oldPriv, msg), ed25519.Sign(newPriv, msg), nil
}

// VerifyKeyRotate verifies both sig_old (against oldPub) and sig_new (against newPub) (§1.3).
func VerifyKeyRotate(oldPub, newPub ed25519.PublicKey, origin, username string, timestamp uint64, sigOld, sigNew []byte) bool {
	msg, err := SignInputKeyRotate(origin, username, oldPub, newPub, timestamp)
	if err != nil {
		return false
	}
	return verifyBytes(oldPub, msg, sigOld) && verifyBytes(newPub, msg, sigNew)
}

func buildContactInput(domain, origin, requestID, fromUser, toUser string, timestamp uint64) ([]byte, error) {
	normOrigin, err := NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	normFrom, err := NormalizeUsername(fromUser)
	if err != nil {
		return nil, err
	}
	normTo, err := NormalizeUsername(toUser)
	if err != nil {
		return nil, err
	}
	return SignInput(
		[]byte(domain),
		[]byte(normOrigin),
		[]byte(requestID),
		[]byte(normFrom),
		[]byte(normTo),
		uint64BE(timestamp),
	), nil
}

// SignInputContactRequest builds the canonical signing input for contact_request (§2.5).
func SignInputContactRequest(origin, requestID, fromUser, toUser string, timestamp uint64) ([]byte, error) {
	return buildContactInput(DomainContactReq, origin, requestID, fromUser, toUser, timestamp)
}

// SignContactRequest signs a contact_request (§2.5).
func SignContactRequest(priv ed25519.PrivateKey, origin, requestID, fromUser, toUser string, timestamp uint64) ([]byte, error) {
	msg, err := SignInputContactRequest(origin, requestID, fromUser, toUser, timestamp)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyContactRequest verifies a contact_request signature (§2.5).
func VerifyContactRequest(pub ed25519.PublicKey, origin, requestID, fromUser, toUser string, timestamp uint64, sig []byte) bool {
	msg, err := SignInputContactRequest(origin, requestID, fromUser, toUser, timestamp)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

// SignInputContactAccept builds the canonical signing input for contact_accept (§2.5).
func SignInputContactAccept(origin, requestID, fromUser, toUser string, timestamp uint64) ([]byte, error) {
	return buildContactInput(DomainContactAccept, origin, requestID, fromUser, toUser, timestamp)
}

// SignContactAccept signs a contact_accept (§2.5).
func SignContactAccept(priv ed25519.PrivateKey, origin, requestID, fromUser, toUser string, timestamp uint64) ([]byte, error) {
	msg, err := SignInputContactAccept(origin, requestID, fromUser, toUser, timestamp)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyContactAccept verifies a contact_accept signature (§2.5).
func VerifyContactAccept(pub ed25519.PublicKey, origin, requestID, fromUser, toUser string, timestamp uint64, sig []byte) bool {
	msg, err := SignInputContactAccept(origin, requestID, fromUser, toUser, timestamp)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

func buildOfferAnswerInput(domain, origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate) ([]byte, error) {
	normOrigin, err := NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	normFrom, err := NormalizeUsername(fromUser)
	if err != nil {
		return nil, err
	}
	normTo, err := NormalizeUsername(toUser)
	if err != nil {
		return nil, err
	}
	return SignInput(
		[]byte(domain),
		[]byte(normOrigin),
		[]byte(sessionID),
		[]byte(normFrom),
		[]byte(normTo),
		uint64BE(timestamp),
		[]byte(iceUfrag),
		[]byte(icePwd),
		EncodeCandidates(candidates),
	), nil
}

// SignInputConnectOffer builds the canonical signing input for connect_offer (§2.6).
func SignInputConnectOffer(origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate) ([]byte, error) {
	return buildOfferAnswerInput(DomainOffer, origin, sessionID, fromUser, toUser, timestamp, iceUfrag, icePwd, candidates)
}

// SignConnectOffer signs a connect_offer (§2.6).
func SignConnectOffer(priv ed25519.PrivateKey, origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate) ([]byte, error) {
	msg, err := SignInputConnectOffer(origin, sessionID, fromUser, toUser, timestamp, iceUfrag, icePwd, candidates)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyConnectOffer verifies a connect_offer signature (§2.6).
func VerifyConnectOffer(pub ed25519.PublicKey, origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate, sig []byte) bool {
	msg, err := SignInputConnectOffer(origin, sessionID, fromUser, toUser, timestamp, iceUfrag, icePwd, candidates)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

// SignInputConnectAnswer builds the canonical signing input for connect_answer (§2.6).
func SignInputConnectAnswer(origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate) ([]byte, error) {
	return buildOfferAnswerInput(DomainAnswer, origin, sessionID, fromUser, toUser, timestamp, iceUfrag, icePwd, candidates)
}

// SignConnectAnswer signs a connect_answer (§2.6).
func SignConnectAnswer(priv ed25519.PrivateKey, origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate) ([]byte, error) {
	msg, err := SignInputConnectAnswer(origin, sessionID, fromUser, toUser, timestamp, iceUfrag, icePwd, candidates)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyConnectAnswer verifies a connect_answer signature (§2.6).
func VerifyConnectAnswer(pub ed25519.PublicKey, origin, sessionID, fromUser, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []Candidate, sig []byte) bool {
	msg, err := SignInputConnectAnswer(origin, sessionID, fromUser, toUser, timestamp, iceUfrag, icePwd, candidates)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

// SignInputConnectReject builds the canonical signing input for connect_reject (§2.6).
func SignInputConnectReject(origin, sessionID, fromUser, toUser string, timestamp uint64, reason string) ([]byte, error) {
	normOrigin, err := NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	normFrom, err := NormalizeUsername(fromUser)
	if err != nil {
		return nil, err
	}
	normTo, err := NormalizeUsername(toUser)
	if err != nil {
		return nil, err
	}
	return SignInput(
		[]byte(DomainReject),
		[]byte(normOrigin),
		[]byte(sessionID),
		[]byte(normFrom),
		[]byte(normTo),
		uint64BE(timestamp),
		[]byte(reason),
	), nil
}

// SignConnectReject signs a connect_reject (§2.6).
func SignConnectReject(priv ed25519.PrivateKey, origin, sessionID, fromUser, toUser string, timestamp uint64, reason string) ([]byte, error) {
	msg, err := SignInputConnectReject(origin, sessionID, fromUser, toUser, timestamp, reason)
	if err != nil {
		return nil, err
	}
	return signBytes(priv, msg)
}

// VerifyConnectReject verifies a connect_reject signature (§2.6).
func VerifyConnectReject(pub ed25519.PublicKey, origin, sessionID, fromUser, toUser string, timestamp uint64, reason string, sig []byte) bool {
	msg, err := SignInputConnectReject(origin, sessionID, fromUser, toUser, timestamp, reason)
	if err != nil {
		return false
	}
	return verifyBytes(pub, msg, sig)
}

// ComparePublicKeys performs unsigned lexicographical byte comparison (§2.6 glare resolution).
func ComparePublicKeys(a, b []byte) int {
	return bytes.Compare(a, b)
}

// SafetyNumber computes the 60-digit pairwise Safety Number formatted as twelve
// space-separated 5-digit groups (§1.3). Returns "" if either key is not 32 bytes.
func SafetyNumber(pkA, pkB []byte) string {
	if len(pkA) != ed25519.PublicKeySize || len(pkB) != ed25519.PublicKeySize {
		return ""
	}
	pkLo, pkHi := pkA, pkB
	if ComparePublicKeys(pkA, pkB) > 0 {
		pkLo, pkHi = pkB, pkA
	}
	h := sha512.New()
	h.Write([]byte(DomainSafetyNumber))
	h.Write(pkLo)
	h.Write(pkHi)
	digest := h.Sum(nil)

	groups := make([]string, 12)
	for i := 0; i < 12; i++ {
		c := digest[i*5 : i*5+5]
		val := uint64(c[0])<<32 | uint64(c[1])<<24 | uint64(c[2])<<16 | uint64(c[3])<<8 | uint64(c[4])
		groups[i] = fmt.Sprintf("%05d", val%100000)
	}
	return strings.Join(groups, " ")
}

// GenerateSelfSignedCert creates an X.509 v3 self-signed certificate wrapping
// the given Ed25519 private key for QUIC mTLS (§3.1).
func GenerateSelfSignedCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return tls.Certificate{}, ErrInvalidPrivateKey
	}
	pub := priv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Unix(0, 0).UTC(),
		NotAfter:              time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, priv)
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

// ExtractEd25519PubKey extracts the raw 32-byte Ed25519 public key from an
// X.509 certificate, ignoring notBefore/notAfter validity dates (§3.1).
func ExtractEd25519PubKey(cert *x509.Certificate) (ed25519.PublicKey, error) {
	if cert == nil {
		return nil, ErrInvalidCert
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidCert
	}
	out := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(out, pub)
	return out, nil
}
