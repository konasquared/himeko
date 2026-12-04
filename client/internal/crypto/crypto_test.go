package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestKeypairAndBase64(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("unexpected key sizes: pub=%d priv=%d", len(pub), len(priv))
	}
	enc := EncodeBase64(pub)
	if !strings.HasSuffix(enc, "=") {
		t.Fatalf("expected standard padded base64 for 32 bytes, got %q", enc)
	}
	dec, err := DecodePublicKeyBase64(enc)
	if err != nil {
		t.Fatalf("DecodePublicKeyBase64: %v", err)
	}
	if !bytes.Equal(dec, pub) {
		t.Fatalf("decoded pubkey mismatch")
	}
	if _, err := DecodePublicKeyBase64(strings.TrimRight(enc, "=")); err == nil {
		t.Fatalf("expected error for unpadded base64")
	}
	if _, err := DecodePublicKeyBase64(EncodeBase64([]byte{1, 2, 3})); err == nil {
		t.Fatalf("expected error for wrong key length")
	}
}

func TestNormalizeUsername(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"Alice", "alice", true},
		{"a_b.c-1", "a_b.c-1", true},
		{"abc", "abc", true},
		{strings.Repeat("a", 32), strings.Repeat("a", 32), true},
		{"ab", "", false},
		{strings.Repeat("a", 33), "", false},
		{"alice!", "", false},
		{"alice bob", "", false},
		{"äpfel", "", false},
	}
	for _, tc := range cases {
		got, err := NormalizeUsername(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("NormalizeUsername(%q): err=%v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && got != tc.want {
			t.Errorf("NormalizeUsername(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeOrigin(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"HTTPS://DIR.EXAMPLE.COM/", "https://dir.example.com", true},
		{"https://dir.example.com:443", "https://dir.example.com", true},
		{"http://127.0.0.1:80/", "http://127.0.0.1", true},
		{"http://127.0.0.1:8000/", "http://127.0.0.1:8000", true},
		{"http://[::1]:8000/", "http://[::1]:8000", true},
		{"https://[::1]/", "https://[::1]", true},
		{"ftp://dir.example.com", "", false},
		{"https://dir.example.com/api", "", false},
		{"https://user@dir.example.com", "", false},
		{"https://dir.example.com?x=1", "", false},
		{"https://", "", false},
	}
	for _, tc := range cases {
		got, err := NormalizeOrigin(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("NormalizeOrigin(%q): err=%v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && got != tc.want {
			t.Errorf("NormalizeOrigin(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSignInputAndCandEncKnownAnswerVectors(t *testing.T) {
	// Known-answer vector for LP and SignInput:
	// SignInput([]byte("abc"), []byte{0xde, 0xad})
	// = 00000003 616263 00000002 dead
	gotSign := SignInput([]byte("abc"), []byte{0xde, 0xad})
	wantSignHex := "0000000361626300000002dead"
	if gotHex := hex.EncodeToString(gotSign); gotHex != wantSignHex {
		t.Fatalf("SignInput vector mismatch:\n got: %s\nwant: %s", gotHex, wantSignHex)
	}

	// Known-answer vector for EncodeCandidates (CAND_ENC):
	// 2 candidates:
	// 1) kind="host", ip="10.0.0.1", port=51234 (0xc822), priority=2122260223 (0x7e7f1eff), foundation="1"
	// 2) kind="srflx", ip="203.0.113.10", port=49152 (0xc000), priority=1686052607 (0x647f1eff), foundation="2"
	cands := []Candidate{
		{Kind: "host", IP: "10.0.0.1", Port: 51234, Priority: 2122260223, Foundation: "1"},
		{Kind: "srflx", IP: "203.0.113.10", Port: 49152, Priority: 1686052607, Foundation: "2"},
	}
	gotCand := EncodeCandidates(cands)
	wantCandHex := strings.Join([]string{
		"00000002",                             // count = 2
		"00000004" + hex.EncodeToString([]byte("host")),
		"00000008" + hex.EncodeToString([]byte("10.0.0.1")),
		"c822",                                 // port 51234 (2B, no LP)
		"7e7f1eff",                             // priority 2122260223 (4B, no LP)
		"00000001" + hex.EncodeToString([]byte("1")),
		"00000005" + hex.EncodeToString([]byte("srflx")),
		"0000000c" + hex.EncodeToString([]byte("203.0.113.10")),
		"c000",                                 // port 49152 (2B, no LP)
		"647f1eff",                             // priority 1686052607 (4B, no LP)
		"00000001" + hex.EncodeToString([]byte("2")),
	}, "")
	if gotHex := hex.EncodeToString(gotCand); gotHex != wantCandHex {
		t.Fatalf("EncodeCandidates vector mismatch:\n got: %s\nwant: %s", gotHex, wantCandHex)
	}
}

func TestSafetyNumberKnownAnswerVector(t *testing.T) {
	pkA := bytes.Repeat([]byte{0x01}, 32)
	pkB := bytes.Repeat([]byte{0x02}, 32)

	// Independent reference calculation per §1.3.
	h := sha512.New()
	h.Write([]byte("himeko-safety-number-v0.1"))
	h.Write(pkA)
	h.Write(pkB)
	digest := h.Sum(nil)
	var expectedParts [12]string
	for i := 0; i < 12; i++ {
		chunk := digest[i*5 : i*5+5]
		var buf [8]byte
		copy(buf[3:], chunk)
		v := binary.BigEndian.Uint64(buf[:])
		expectedParts[i] = fmt.Sprintf("%05d", v%100000)
	}
	want := strings.Join(expectedParts[:], " ")

	gotAB := SafetyNumber(pkA, pkB)
	gotBA := SafetyNumber(pkB, pkA)
	if gotAB != want {
		t.Fatalf("SafetyNumber mismatch: got %q, want %q", gotAB, want)
	}
	if gotAB != gotBA {
		t.Fatalf("SafetyNumber is not symmetric: %q vs %q", gotAB, gotBA)
	}
	if fields := strings.Fields(gotAB); len(fields) != 12 {
		t.Fatalf("expected 12 groups, got %d", len(fields))
	}
	// Fixed known-answer string check so any future accidental change fails immediately.
	const known = "50252 43720 36828 68438 38773 84484 63892 01617 80915 31626 96555 46286"
	if gotAB != known {
		t.Fatalf("SafetyNumber fixed KAT mismatch: got %q, want %q", gotAB, known)
	}
	if SafetyNumber([]byte{1, 2}, pkB) != "" {
		t.Fatalf("expected empty safety number on invalid key length")
	}
}

func TestComparePublicKeys(t *testing.T) {
	a := make([]byte, 32)
	b := make([]byte, 32)
	a[0] = 0x7f
	b[0] = 0x80 // tests unsigned byte comparison (0x80 > 0x7f)
	if ComparePublicKeys(a, b) >= 0 {
		t.Fatalf("expected a < b under unsigned comparison")
	}
	if ComparePublicKeys(b, a) <= 0 {
		t.Fatalf("expected b > a under unsigned comparison")
	}
	if ComparePublicKeys(a, a) != 0 {
		t.Fatalf("expected a == a")
	}
}

func TestAllSigningDomainsRoundTripAndTamper(t *testing.T) {
	pubA, privA, _ := GenerateKeypair()
	pubB, privB, _ := GenerateKeypair()
	nonce := bytes.Repeat([]byte{0xaa}, 32)
	origin := "HTTPS://Dir.Example.com/"
	ts := uint64(1733349284)

	// 1. Register
	sig, err := SignRegister(privA, origin, "Alice", pubA, nonce)
	if err != nil {
		t.Fatalf("SignRegister: %v", err)
	}
	if !VerifyRegister(pubA, "https://dir.example.com", "alice", pubA, nonce, sig) {
		t.Fatalf("VerifyRegister failed")
	}
	if VerifyRegister(pubA, "http://dir.example.com", "alice", pubA, nonce, sig) {
		t.Fatalf("VerifyRegister accepted wrong origin")
	}

	// 2. WS Auth
	sig, err = SignWSAuth(privA, origin, "alice", pubA, nonce)
	if err != nil {
		t.Fatalf("SignWSAuth: %v", err)
	}
	if !VerifyWSAuth(pubA, origin, "Alice", pubA, nonce, sig) {
		t.Fatalf("VerifyWSAuth failed")
	}
	// Cross-domain replay must fail
	if VerifyRegister(pubA, origin, "alice", pubA, nonce, sig) {
		t.Fatalf("WSAuth signature accepted for Register")
	}

	// 3. Key Rotate
	sigOld, sigNew, err := SignKeyRotate(privA, privB, origin, "alice", ts)
	if err != nil {
		t.Fatalf("SignKeyRotate: %v", err)
	}
	if !VerifyKeyRotate(pubA, pubB, origin, "alice", ts, sigOld, sigNew) {
		t.Fatalf("VerifyKeyRotate failed")
	}
	if VerifyKeyRotate(pubA, pubB, origin, "alice", ts+1, sigOld, sigNew) {
		t.Fatalf("VerifyKeyRotate accepted tampered timestamp")
	}

	// 4. Contact Request
	sig, err = SignContactRequest(privA, origin, "req-1", "alice", "bob", ts)
	if err != nil {
		t.Fatalf("SignContactRequest: %v", err)
	}
	if !VerifyContactRequest(pubA, origin, "req-1", "alice", "bob", ts, sig) {
		t.Fatalf("VerifyContactRequest failed")
	}
	if VerifyContactRequest(pubA, origin, "req-1", "alice", "eve", ts, sig) {
		t.Fatalf("VerifyContactRequest accepted wrong recipient")
	}

	// 5. Contact Accept
	sig, err = SignContactAccept(privB, origin, "req-1", "bob", "alice", ts)
	if err != nil {
		t.Fatalf("SignContactAccept: %v", err)
	}
	if !VerifyContactAccept(pubB, origin, "req-1", "bob", "alice", ts, sig) {
		t.Fatalf("VerifyContactAccept failed")
	}
	if VerifyContactRequest(pubB, origin, "req-1", "bob", "alice", ts, sig) {
		t.Fatalf("ContactAccept signature accepted for ContactRequest")
	}

	cands := []Candidate{
		{Kind: "host", IP: "2001:db8::1", Port: 50000, Priority: 123456, Foundation: "1"},
	}

	// 6. Connect Offer
	sig, err = SignConnectOffer(privA, origin, "sess-1", "alice", "bob", ts, "ufrag", "pwd-123456789012345678", cands)
	if err != nil {
		t.Fatalf("SignConnectOffer: %v", err)
	}
	if !VerifyConnectOffer(pubA, origin, "sess-1", "alice", "bob", ts, "ufrag", "pwd-123456789012345678", cands, sig) {
		t.Fatalf("VerifyConnectOffer failed")
	}
	tampered := []Candidate{{Kind: "host", IP: "2001:db8::2", Port: 50000, Priority: 123456, Foundation: "1"}}
	if VerifyConnectOffer(pubA, origin, "sess-1", "alice", "bob", ts, "ufrag", "pwd-123456789012345678", tampered, sig) {
		t.Fatalf("VerifyConnectOffer accepted tampered candidate")
	}

	// 7. Connect Answer
	sig, err = SignConnectAnswer(privB, origin, "sess-1", "bob", "alice", ts, "ufrag2", "pwd2-12345678901234567", cands)
	if err != nil {
		t.Fatalf("SignConnectAnswer: %v", err)
	}
	if !VerifyConnectAnswer(pubB, origin, "sess-1", "bob", "alice", ts, "ufrag2", "pwd2-12345678901234567", cands, sig) {
		t.Fatalf("VerifyConnectAnswer failed")
	}
	if VerifyConnectOffer(pubB, origin, "sess-1", "bob", "alice", ts, "ufrag2", "pwd2-12345678901234567", cands, sig) {
		t.Fatalf("ConnectAnswer signature accepted for ConnectOffer")
	}

	// 8. Connect Reject
	sig, err = SignConnectReject(privB, origin, "sess-1", "bob", "alice", ts, "busy")
	if err != nil {
		t.Fatalf("SignConnectReject: %v", err)
	}
	if !VerifyConnectReject(pubB, origin, "sess-1", "bob", "alice", ts, "busy", sig) {
		t.Fatalf("VerifyConnectReject failed")
	}
	if VerifyConnectReject(pubB, origin, "sess-1", "bob", "alice", ts, "declined", sig) {
		t.Fatalf("VerifyConnectReject accepted tampered reason")
	}
}

func TestSelfSignedCertAndExpiredDateIgnored(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	tlsCert, err := GenerateSelfSignedCert(priv)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	extracted, err := ExtractEd25519PubKey(tlsCert.Leaf)
	if err != nil {
		t.Fatalf("ExtractEd25519PubKey: %v", err)
	}
	if !bytes.Equal(extracted, pub) {
		t.Fatalf("extracted public key mismatch")
	}

	// Explicitly verify ExtractEd25519PubKey ignores expired NotBefore/NotAfter (§3.1).
	expiredTmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &expiredTmpl, &expiredTmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	expiredCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	extractedExpired, err := ExtractEd25519PubKey(expiredCert)
	if err != nil {
		t.Fatalf("ExtractEd25519PubKey on expired cert: %v", err)
	}
	if !bytes.Equal(extractedExpired, pub) {
		t.Fatalf("extracted expired cert public key mismatch")
	}
}
