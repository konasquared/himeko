package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"himeko/client/internal/ice"
	"himeko/client/internal/wire"
)

type testPeer struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	demux *ice.DemuxConn
	ep    *Endpoint
}

func newTestPeer(t *testing.T, auth PeerAuthorizer) *testPeer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	demux := ice.NewDemuxConn(sock)
	ep, err := NewEndpoint(demux, EndpointConfig{
		IdentityPrivKey: priv,
		PeerAuthorizer:  auth,
	})
	if err != nil {
		demux.Close()
		t.Fatalf("NewEndpoint: %v", err)
	}
	t.Cleanup(func() {
		_ = ep.Close()
		_ = demux.Close()
	})
	return &testPeer{pub: pub, priv: priv, demux: demux, ep: ep}
}

func TestFullTwoPeerICEPlusQUICmTLSMessaging(t *testing.T) {
	var bobPub, alicePub ed25519.PublicKey
	alice := newTestPeer(t, func(pk ed25519.PublicKey) bool { return bytes.Equal(pk, bobPub) })
	alicePub = alice.pub
	bob := newTestPeer(t, func(pk ed25519.PublicKey) bool { return bytes.Equal(pk, alicePub) })
	bobPub = bob.pub

	// Run ICE handshake over the same DemuxConns that host the QUIC Endpoints.
	uA, pA, _ := ice.GenerateCredentials()
	uB, pB, _ := ice.GenerateCredentials()
	candsA, clA, err := ice.GatherCandidates(context.Background(), alice.demux, ice.GatherConfig{})
	if err != nil {
		t.Fatalf("Gather A: %v", err)
	}
	defer clA.Close()
	candsB, clB, err := ice.GatherCandidates(context.Background(), bob.demux, ice.GatherConfig{})
	if err != nil {
		t.Fatalf("Gather B: %v", err)
	}
	defer clB.Close()

	sessIceA, err := ice.NewSession(alice.demux, ice.SessionConfig{
		Role:             ice.RoleControlling,
		LocalUfrag:       uA,
		LocalPwd:         pA,
		RemoteUfrag:      uB,
		RemotePwd:        pB,
		LocalCandidates:  candsA,
		RemoteCandidates: candsB,
		Timeout:          3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSession A: %v", err)
	}
	sessIceB, err := ice.NewSession(bob.demux, ice.SessionConfig{
		Role:             ice.RoleControlled,
		LocalUfrag:       uB,
		LocalPwd:         pB,
		RemoteUfrag:      uA,
		RemotePwd:        pA,
		LocalCandidates:  candsB,
		RemoteCandidates: candsA,
		Timeout:          3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSession B: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := sessIceB.Run(context.Background())
		errCh <- err
	}()
	nomA, err := sessIceA.Run(context.Background())
	if err != nil {
		t.Fatalf("sessIceA.Run: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("sessIceB.Run: %v", err)
	}

	// Dial QUIC mTLS over the nominated pair on the shared DemuxConn!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	acceptCh := make(chan *Session, 1)
	acceptErrCh := make(chan error, 1)
	go func() {
		s, err := bob.ep.Accept(ctx)
		if err != nil {
			acceptErrCh <- err
			return
		}
		acceptCh <- s
	}()

	aliceSess, err := alice.ep.Dial(ctx, nomA.RemoteAddr, bob.pub)
	if err != nil {
		t.Fatalf("alice.ep.Dial: %v", err)
	}
	defer aliceSess.Close(wire.ErrNormalClose, "done")

	var bobSess *Session
	select {
	case bobSess = <-acceptCh:
	case err := <-acceptErrCh:
		t.Fatalf("bob.ep.Accept: %v", err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for Accept")
	}
	defer bobSess.Close(wire.ErrNormalClose, "done")

	if !bytes.Equal(aliceSess.PeerPubKey(), bob.pub) {
		t.Fatalf("aliceSess.PeerPubKey mismatch")
	}
	if !bytes.Equal(bobSess.PeerPubKey(), alice.pub) {
		t.Fatalf("bobSess.PeerPubKey mismatch")
	}

	// Alice sends typing + message -> Bob receives -> Bob sends ack + reply -> Alice receives.
	if err := aliceSess.SendTyping(true); err != nil {
		t.Fatalf("alice SendTyping: %v", err)
	}
	msg1 := wire.ChatMsg{ID: "msg-1", Seq: 1, Timestamp: 1733349284123, Body: "hello bob"}
	if err := aliceSess.SendMessage(msg1); err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}

	ev1 := mustRecvEvent(t, bobSess.Incoming())
	if ev1.Kind != EventTyping || !ev1.Typing.Active {
		t.Fatalf("expected typing=true, got %+v", ev1)
	}
	ev2 := mustRecvEvent(t, bobSess.Incoming())
	if ev2.Kind != EventChatMsg || *ev2.Msg != msg1 {
		t.Fatalf("expected msg1, got %+v", ev2)
	}

	ack1 := wire.ChatAck{ID: msg1.ID, Status: "delivered"}
	if err := bobSess.SendAck(ack1); err != nil {
		t.Fatalf("bob SendAck: %v", err)
	}
	msg2 := wire.ChatMsg{ID: "msg-2", Seq: 1, Timestamp: 1733349284999, Body: "hi alice"}
	if err := bobSess.SendMessage(msg2); err != nil {
		t.Fatalf("bob SendMessage: %v", err)
	}

	ev3 := mustRecvEvent(t, aliceSess.Incoming())
	if ev3.Kind != EventChatAck || *ev3.Ack != ack1 {
		t.Fatalf("expected ack1, got %+v", ev3)
	}
	ev4 := mustRecvEvent(t, aliceSess.Incoming())
	if ev4.Kind != EventChatMsg || *ev4.Msg != msg2 {
		t.Fatalf("expected msg2, got %+v", ev4)
	}

	// Graceful close propagation.
	_ = aliceSess.Close(wire.ErrNormalClose, "bye")
	evClose := waitForCloseEvent(t, bobSess.Incoming())
	if evClose.CloseCode != wire.ErrNormalClose {
		t.Fatalf("expected ErrNormalClose, got 0x%04x", uint64(evClose.CloseCode))
	}
}

func TestSimultaneousDialAndAcceptOnSingleEndpoint(t *testing.T) {
	// Peer A accepts from Peer C while simultaneously dialing Peer B, all on Peer A's single Endpoint.
	var pubA, pubB, pubC ed25519.PublicKey
	peerA := newTestPeer(t, func(pk ed25519.PublicKey) bool { return bytes.Equal(pk, pubC) })
	pubA = peerA.pub
	peerB := newTestPeer(t, func(pk ed25519.PublicKey) bool { return bytes.Equal(pk, pubA) })
	pubB = peerB.pub
	peerC := newTestPeer(t, func(pk ed25519.PublicKey) bool { return bytes.Equal(pk, pubA) })
	pubC = peerC.pub

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Start A -> B dial and C -> A dial concurrently.
	type dialRes struct {
		s   *Session
		err error
	}
	abCh := make(chan dialRes, 1)
	caCh := make(chan dialRes, 1)
	go func() {
		s, err := peerA.ep.Dial(ctx, peerB.ep.LocalAddr(), pubB)
		abCh <- dialRes{s, err}
	}()
	go func() {
		s, err := peerC.ep.Dial(ctx, peerA.ep.LocalAddr(), pubA)
		caCh <- dialRes{s, err}
	}()

	sessAFromC, err := peerA.ep.Accept(ctx)
	if err != nil {
		t.Fatalf("peerA Accept: %v", err)
	}
	defer sessAFromC.Close(wire.ErrNormalClose, "done")

	sessBFromA, err := peerB.ep.Accept(ctx)
	if err != nil {
		t.Fatalf("peerB Accept: %v", err)
	}
	defer sessBFromA.Close(wire.ErrNormalClose, "done")

	rAB := <-abCh
	if rAB.err != nil {
		t.Fatalf("peerA Dial B: %v", rAB.err)
	}
	defer rAB.s.Close(wire.ErrNormalClose, "done")

	rCA := <-caCh
	if rCA.err != nil {
		t.Fatalf("peerC Dial A: %v", rCA.err)
	}
	defer rCA.s.Close(wire.ErrNormalClose, "done")

	if err := rAB.s.SendMessage(wire.ChatMsg{ID: "ab-1", Seq: 1, Timestamp: 1, Body: "a->b"}); err != nil {
		t.Fatalf("send a->b: %v", err)
	}
	if err := rCA.s.SendMessage(wire.ChatMsg{ID: "ca-1", Seq: 1, Timestamp: 1, Body: "c->a"}); err != nil {
		t.Fatalf("send c->a: %v", err)
	}

	evB := mustRecvEvent(t, sessBFromA.Incoming())
	if evB.Kind != EventChatMsg || evB.Msg.Body != "a->b" {
		t.Fatalf("unexpected event on B: %+v", evB)
	}
	evA := mustRecvEvent(t, sessAFromC.Incoming())
	if evA.Kind != EventChatMsg || evA.Msg.Body != "c->a" {
		t.Fatalf("unexpected event on A: %+v", evA)
	}
}

func TestExpiredCertAcceptedAndMismatchedKeyRejected(t *testing.T) {
	// Construct an intentionally expired Ed25519 cert (1990-1991) to verify §3.1 ignores notBefore/notAfter.
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	expiredCert := mustMakeExpiredCert(t, privA)

	sockA, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	demuxA := ice.NewDemuxConn(sockA)
	defer demuxA.Close()

	sockB, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	demuxB := ice.NewDemuxConn(sockB)
	defer demuxB.Close()

	trA := &quic.Transport{Conn: demuxA}
	defer trA.Close()
	trB := &quic.Transport{Conn: demuxB}
	defer trB.Close()

	serverTLS := buildServerTLSConfig(expiredCert, func(pk ed25519.PublicKey) bool {
		return bytes.Equal(pk, pubB)
	})
	lnA, err := trA.Listen(serverTLS, normalizeQUICConfig(nil))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer lnA.Close()

	certB, _ := GenerateSelfSignedCert(privB)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	accepted := make(chan ed25519.PublicKey, 4)
	go func() {
		for {
			c, err := lnA.Accept(ctx)
			if err != nil {
				return
			}
			pk, _ := ExtractEd25519PubKey(c.ConnectionState().TLS.PeerCertificates[0])
			accepted <- pk
			_ = c.CloseWithError(wire.ErrNormalClose, "ok")
		}
	}()

	// 1. Dial with matching pubA must succeed despite expired cert.
	connOK, err := trB.Dial(ctx, sockA.LocalAddr(), buildClientTLSConfig(certB, pubA), normalizeQUICConfig(nil))
	if err != nil {
		t.Fatalf("expected expired cert with matching key to succeed, got %v", err)
	}
	_ = connOK.CloseWithError(wire.ErrNormalClose, "ok")
	select {
	case got := <-accepted:
		if !bytes.Equal(got, pubB) {
			t.Fatalf("server accepted unexpected key")
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for server accept")
	}

	// 2. Dial expecting a wrong public key must fail TLS verification.
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := trB.Dial(ctx, sockA.LocalAddr(), buildClientTLSConfig(certB, wrongPub), normalizeQUICConfig(nil)); err == nil {
		t.Fatalf("expected Dial with mismatched peer pubkey to fail")
	}

	// 3. Unauthorized client key must be rejected by server PeerAuthorizer (TLS alert on handshake completion).
	_, privC, _ := ed25519.GenerateKey(rand.Reader)
	certC, _ := GenerateSelfSignedCert(privC)
	connC, err := trB.Dial(ctx, sockA.LocalAddr(), buildClientTLSConfig(certC, pubA), normalizeQUICConfig(nil))
	if err == nil {
		// In TLS 1.3, server's rejection of client cert arrives as a post-flight TLS alert.
		_, streamErr := connC.AcceptStream(ctx)
		_ = connC.CloseWithError(0, "")
		if streamErr == nil {
			t.Fatalf("expected unauthorized client connection to be rejected by server")
		}
	}
	select {
	case got := <-accepted:
		t.Fatalf("server must not accept unauthorized peer key, got %x", got)
	case <-time.After(100 * time.Millisecond):
	}

	// 4. Endpoint.Dial against an Endpoint rejecting the client's key must return an error.
	epSrv := newTestPeer(t, func(pk ed25519.PublicKey) bool { return bytes.Equal(pk, pubB) })
	epUnauth := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
	if _, err := epUnauth.ep.Dial(ctx, epSrv.ep.LocalAddr(), epSrv.pub); err == nil {
		t.Fatalf("expected Endpoint.Dial with unauthorized identity to fail")
	}
}

func TestProtocolErrorConditions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Helper to dial a raw QUIC connection directly to an Endpoint's UDP address.
	dialRaw := func(t *testing.T, target *testPeer) (*quic.Conn, func()) {
		t.Helper()
		pubC, privC, _ := ed25519.GenerateKey(rand.Reader)
		_ = pubC
		certC, _ := GenerateSelfSignedCert(privC)
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		tr := &quic.Transport{Conn: sock}
		conn, err := tr.Dial(ctx, target.ep.LocalAddr(), buildClientTLSConfig(certC, target.pub), normalizeQUICConfig(nil))
		if err != nil {
			tr.Close()
			sock.Close()
			t.Fatalf("raw Dial: %v", err)
		}
		return conn, func() {
			_ = conn.CloseWithError(0, "")
			_ = tr.Close()
			_ = sock.Close()
		}
	}

	// 1. Incompatible encoding -> 0x0102 ErrIncompatibleEncoding.
	t.Run("incompatible_encoding", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		ctrl, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("OpenStreamSync: %v", err)
		}
		_, _ = ctrl.Write([]byte{wire.StreamControl})
		_ = wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{Encodings: []string{"cbor"}})

		assertConnClosedWithCode(t, conn, wire.ErrIncompatibleEncoding)
	})

	// 2. Duplicate Control stream (0x01) -> 0x0101 ErrProtocolError.
	t.Run("duplicate_control_stream", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		ctrl, _ := conn.OpenStreamSync(ctx)
		_, _ = ctrl.Write([]byte{wire.StreamControl})
		_ = wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{Encodings: []string{"json"}})
		_, _ = wire.ReadFrame(ctrl)

		dup, _ := conn.OpenStreamSync(ctx)
		_, _ = dup.Write([]byte{wire.StreamControl})

		assertConnClosedWithCode(t, conn, wire.ErrProtocolError)
	})

	// 3. Duplicate Chat stream (0x02) -> 0x0101 ErrProtocolError.
	t.Run("duplicate_chat_stream", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		ctrl, _ := conn.OpenStreamSync(ctx)
		_, _ = ctrl.Write([]byte{wire.StreamControl})
		_ = wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{Encodings: []string{"json"}})
		_, _ = wire.ReadFrame(ctrl)

		chat, _ := conn.OpenStreamSync(ctx)
		_, _ = chat.Write([]byte{wire.StreamChat})
		_ = wire.WriteJSONFrame(chat, wire.FrameChatOpen, wire.ChatOpen{})

		sess, err := srv.ep.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		defer sess.Close(wire.ErrNormalClose, "")

		dupChat, _ := conn.OpenStreamSync(ctx)
		_, _ = dupChat.Write([]byte{wire.StreamChat})

		assertConnClosedWithCode(t, conn, wire.ErrProtocolError)
	})

	// 4. Unknown stream type byte -> 0x0101 ErrProtocolError.
	t.Run("unknown_stream_type", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		s, _ := conn.OpenStreamSync(ctx)
		_, _ = s.Write([]byte{0x55})

		assertConnClosedWithCode(t, conn, wire.ErrProtocolError)
	})

	// 5. Unknown critical frame -> 0x0104 ErrUnsupportedFrame.
	t.Run("unknown_critical_frame", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		ctrl, _ := conn.OpenStreamSync(ctx)
		_, _ = ctrl.Write([]byte{wire.StreamControl})
		_ = wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{Encodings: []string{"json"}})
		_, _ = wire.ReadFrame(ctrl)

		chat, _ := conn.OpenStreamSync(ctx)
		_, _ = chat.Write([]byte{wire.StreamChat})
		_ = wire.WriteJSONFrame(chat, wire.FrameChatOpen, wire.ChatOpen{})

		sess, err := srv.ep.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		defer sess.Close(wire.ErrNormalClose, "")

		_ = wire.WriteFrame(chat, 0x22, []byte(`{}`))
		assertConnClosedWithCode(t, conn, wire.ErrUnsupportedFrame)
	})

	// 6. Oversize frame header -> 0x0103 ErrFrameTooLarge.
	t.Run("frame_too_large", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		ctrl, _ := conn.OpenStreamSync(ctx)
		_, _ = ctrl.Write([]byte{wire.StreamControl})
		_ = wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{Encodings: []string{"json"}})
		_, _ = wire.ReadFrame(ctrl)

		chat, _ := conn.OpenStreamSync(ctx)
		_, _ = chat.Write([]byte{wire.StreamChat})
		_ = wire.WriteJSONFrame(chat, wire.FrameChatOpen, wire.ChatOpen{})

		sess, err := srv.ep.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		defer sess.Close(wire.ErrNormalClose, "")

		var hdr [5]byte
		hdr[0] = wire.FrameChatMsg
		binary.BigEndian.PutUint32(hdr[1:5], wire.MaxPayloadSize+1)
		_, _ = chat.Write(hdr[:])

		assertConnClosedWithCode(t, conn, wire.ErrFrameTooLarge)
	})

	// 7. Unknown optional frame (0x99) discarded without breaking subsequent CHAT_MSG.
	t.Run("unknown_optional_frame_ignored", func(t *testing.T) {
		srv := newTestPeer(t, func(ed25519.PublicKey) bool { return true })
		conn, cleanup := dialRaw(t, srv)
		defer cleanup()

		ctrl, _ := conn.OpenStreamSync(ctx)
		_, _ = ctrl.Write([]byte{wire.StreamControl})
		_ = wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{Encodings: []string{"json"}})
		_, _ = wire.ReadFrame(ctrl)

		chat, _ := conn.OpenStreamSync(ctx)
		_, _ = chat.Write([]byte{wire.StreamChat})
		_ = wire.WriteJSONFrame(chat, wire.FrameChatOpen, wire.ChatOpen{})

		sess, err := srv.ep.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		defer sess.Close(wire.ErrNormalClose, "")

		_ = wire.WriteFrame(chat, 0x99, []byte("ignorable-extension-bytes"))
		want := wire.ChatMsg{ID: "ok-1", Seq: 1, Timestamp: 42, Body: "still alive"}
		_ = wire.WriteJSONFrame(chat, wire.FrameChatMsg, want)

		ev := mustRecvEvent(t, sess.Incoming())
		if ev.Kind != EventChatMsg || *ev.Msg != want {
			t.Fatalf("expected CHAT_MSG after optional frame, got %+v", ev)
		}
	})
}

func mustRecvEvent(t *testing.T, ch <-chan SessionEvent) SessionEvent {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatalf("incoming channel closed unexpectedly")
		}
		return ev
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for SessionEvent")
		return SessionEvent{}
	}
}

func waitForCloseEvent(t *testing.T, ch <-chan SessionEvent) SessionEvent {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("channel closed before EventClosed")
			}
			if ev.Kind == EventClosed {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for EventClosed")
			return SessionEvent{}
		}
	}
}

func assertConnClosedWithCode(t *testing.T, conn *quic.Conn, want quic.ApplicationErrorCode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := conn.AcceptStream(ctx)
	if err == nil {
		t.Fatalf("expected connection closed with 0x%04x, got nil error", uint64(want))
	}
	var appErr *quic.ApplicationError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *quic.ApplicationError(0x%04x), got %T: %v", uint64(want), err, err)
	}
	if appErr.ErrorCode != want {
		t.Fatalf("expected error code 0x%04x, got 0x%04x (%s)", uint64(want), uint64(appErr.ErrorCode), appErr.ErrorMessage)
	}
}

func mustMakeExpiredCert(t *testing.T, priv ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "expired-himeko"},
		NotBefore:    time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(1991, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}
