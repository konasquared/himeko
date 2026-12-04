package p2p

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"himeko/client/internal/ice"
	"himeko/client/internal/wire"
)

const (
	defaultMaxIdleTimeout  = 30 * time.Second
	defaultKeepAlivePeriod = 10 * time.Second
	startupTimeout         = 10 * time.Second
)

// ErrEndpointClosed is returned by Accept after Endpoint.Close is called.
var ErrEndpointClosed = errors.New("p2p: endpoint closed")

// PeerAuthorizer decides whether an authenticated inbound peer's 32-byte Ed25519
// public key is authorized to connect.
type PeerAuthorizer func(pubKey ed25519.PublicKey) bool

// EndpointConfig configures a P2P QUIC Endpoint.
type EndpointConfig struct {
	IdentityPrivKey ed25519.PrivateKey
	PeerAuthorizer  PeerAuthorizer
	QUICConfig      *quic.Config
}

// Endpoint owns a single quic.Transport over an ice.DemuxConn and supports
// simultaneous outbound Dial and inbound Accept connections (§2.6, §3.1).
type Endpoint struct {
	demux      *ice.DemuxConn
	transport  *quic.Transport
	listener   *quic.Listener
	localCert  tls.Certificate
	quicConfig *quic.Config
	authorizer PeerAuthorizer

	acceptCh  chan *Session
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewEndpoint creates a QUIC Transport over demux, configures mTLS 1.3 with the
// identity keypair, and begins listening for inbound QUIC connections.
func NewEndpoint(demux *ice.DemuxConn, cfg EndpointConfig) (*Endpoint, error) {
	if demux == nil {
		return nil, errors.New("p2p: nil DemuxConn")
	}
	cert, err := GenerateSelfSignedCert(cfg.IdentityPrivKey)
	if err != nil {
		return nil, err
	}

	qcfg := normalizeQUICConfig(cfg.QUICConfig)
	tr := &quic.Transport{Conn: demux}
	serverTLS := buildServerTLSConfig(cert, cfg.PeerAuthorizer)
	ln, err := tr.Listen(serverTLS, qcfg)
	if err != nil {
		_ = tr.Close()
		return nil, fmt.Errorf("p2p: quic listen: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ep := &Endpoint{
		demux:      demux,
		transport:  tr,
		listener:   ln,
		localCert:  cert,
		quicConfig: qcfg,
		authorizer: cfg.PeerAuthorizer,
		acceptCh:   make(chan *Session, 32),
		ctx:        ctx,
		cancel:     cancel,
	}

	ep.wg.Add(1)
	go ep.acceptLoop()

	return ep, nil
}

func normalizeQUICConfig(in *quic.Config) *quic.Config {
	var cfg *quic.Config
	if in != nil {
		cfg = in.Clone()
	} else {
		cfg = &quic.Config{}
	}
	// §3.1: 0-RTT MUST be disabled in v0.1.
	cfg.Allow0RTT = false
	if cfg.MaxIdleTimeout <= 0 {
		cfg.MaxIdleTimeout = defaultMaxIdleTimeout
	}
	if cfg.KeepAlivePeriod <= 0 {
		cfg.KeepAlivePeriod = defaultKeepAlivePeriod
	}
	return cfg
}

// LocalAddr returns the local UDP address of the shared socket.
func (e *Endpoint) LocalAddr() net.Addr {
	return e.demux.LocalAddr()
}

// Dial initiates an outbound QUIC + mTLS connection to remoteAddr, verifying that
// the peer presents expectedPeerPubKey, and completes the §3.2 Control/Chat startup.
func (e *Endpoint) Dial(ctx context.Context, remoteAddr net.Addr, expectedPeerPubKey ed25519.PublicKey) (*Session, error) {
	if len(expectedPeerPubKey) != ed25519.PublicKeySize {
		return nil, errors.New("p2p: expectedPeerPubKey must be 32 bytes")
	}

	clientTLS := buildClientTLSConfig(e.localCert, expectedPeerPubKey)
	conn, err := e.transport.Dial(ctx, remoteAddr, clientTLS, e.quicConfig)
	if err != nil {
		return nil, err
	}

	sess, err := e.clientStartup(ctx, conn, expectedPeerPubKey)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func (e *Endpoint) clientStartup(ctx context.Context, conn *quic.Conn, expectedPeerPubKey ed25519.PublicKey) (*Session, error) {
	// 1. Open Control stream (0x01) and send client HELLO.
	ctrl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "open control stream failed")
		return nil, err
	}
	if _, err := ctrl.Write([]byte{wire.StreamControl}); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "write control stream header failed")
		return nil, err
	}
	if err := wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloClient{
		Encodings:    []string{"json"},
		Capabilities: []string{"text"},
	}); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "write client HELLO failed")
		return nil, err
	}

	// 2. Read server HELLO on Control stream.
	frame, err := wire.ReadFrame(ctrl)
	if err != nil {
		if code, ok := wire.ErrorCode(err); ok {
			_ = conn.CloseWithError(code, err.Error())
		} else {
			_ = conn.CloseWithError(wire.ErrProtocolError, "read server HELLO failed")
		}
		return nil, err
	}
	if frame.Type != wire.FrameHello {
		_ = conn.CloseWithError(wire.ErrProtocolError, "expected server HELLO frame")
		return nil, &wire.ProtocolError{Code: wire.ErrProtocolError, Reason: "expected server HELLO frame"}
	}
	hs, err := wire.DecodeHelloServer(frame.Payload)
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, err.Error())
		return nil, err
	}
	if hs.Encoding != "json" {
		_ = conn.CloseWithError(wire.ErrIncompatibleEncoding, "unsupported encoding selected by server")
		return nil, &wire.ProtocolError{Code: wire.ErrIncompatibleEncoding, Reason: "unsupported encoding: " + hs.Encoding}
	}

	// 3. Open Chat stream (0x02) and immediately send 0x10 CHAT_OPEN (§3.2).
	chat, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "open chat stream failed")
		return nil, err
	}
	if _, err := chat.Write([]byte{wire.StreamChat}); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "write chat stream header failed")
		return nil, err
	}
	if err := wire.WriteJSONFrame(chat, wire.FrameChatOpen, wire.ChatOpen{}); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "write CHAT_OPEN failed")
		return nil, err
	}

	return newSession(conn, expectedPeerPubKey, ctrl, chat), nil
}

// Accept waits for and returns the next fully negotiated inbound Session.
func (e *Endpoint) Accept(ctx context.Context) (*Session, error) {
	select {
	case sess, ok := <-e.acceptCh:
		if !ok {
			return nil, ErrEndpointClosed
		}
		return sess, nil
	case <-e.ctx.Done():
		return nil, ErrEndpointClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Endpoint) acceptLoop() {
	defer e.wg.Done()
	defer close(e.acceptCh)

	for {
		conn, err := e.listener.Accept(e.ctx)
		if err != nil {
			return
		}
		e.wg.Add(1)
		go func(c *quic.Conn) {
			defer e.wg.Done()
			e.handleInboundConn(c)
		}(conn)
	}
}

func (e *Endpoint) handleInboundConn(conn *quic.Conn) {
	certs := conn.ConnectionState().TLS.PeerCertificates
	if len(certs) == 0 {
		_ = conn.CloseWithError(wire.ErrProtocolError, "missing peer certificate")
		return
	}
	peerPubKey, err := ExtractEd25519PubKey(certs[0])
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, err.Error())
		return
	}

	startCtx, cancel := context.WithTimeout(e.ctx, startupTimeout)
	defer cancel()

	// 1. Accept Control stream (0x01).
	ctrl, err := conn.AcceptStream(startCtx)
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "accept control stream failed")
		return
	}
	var hdr [1]byte
	if _, err := io.ReadFull(ctrl, hdr[:]); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "read control stream type failed")
		return
	}
	if hdr[0] != wire.StreamControl {
		_ = conn.CloseWithError(wire.ErrProtocolError, fmt.Sprintf("expected control stream 0x01, got 0x%02x", hdr[0]))
		return
	}

	// 2. Read client HELLO, negotiate encoding/capabilities, reply server HELLO.
	frame, err := wire.ReadFrame(ctrl)
	if err != nil {
		if code, ok := wire.ErrorCode(err); ok {
			_ = conn.CloseWithError(code, err.Error())
		} else {
			_ = conn.CloseWithError(wire.ErrProtocolError, "read client HELLO failed")
		}
		return
	}
	if frame.Type != wire.FrameHello {
		_ = conn.CloseWithError(wire.ErrProtocolError, "expected client HELLO frame")
		return
	}
	hc, err := wire.DecodeHelloClient(frame.Payload)
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, err.Error())
		return
	}
	if !slices.Contains(hc.Encodings, "json") {
		_ = conn.CloseWithError(wire.ErrIncompatibleEncoding, "no mutually supported encoding")
		return
	}

	caps := []string{}
	if slices.Contains(hc.Capabilities, "text") {
		caps = append(caps, "text")
	}
	if err := wire.WriteJSONFrame(ctrl, wire.FrameHello, wire.HelloServer{
		Encoding:     "json",
		Capabilities: caps,
	}); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "write server HELLO failed")
		return
	}

	// 3. Accept Chat stream (0x02) and read initial 0x10 CHAT_OPEN.
	chat, err := conn.AcceptStream(startCtx)
	if err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "accept chat stream failed")
		return
	}
	if _, err := io.ReadFull(chat, hdr[:]); err != nil {
		_ = conn.CloseWithError(wire.ErrProtocolError, "read chat stream type failed")
		return
	}
	if hdr[0] != wire.StreamChat {
		_ = conn.CloseWithError(wire.ErrProtocolError, fmt.Sprintf("expected chat stream 0x02, got 0x%02x", hdr[0]))
		return
	}

	openFrame, err := wire.ReadFrame(chat)
	if err != nil {
		if code, ok := wire.ErrorCode(err); ok {
			_ = conn.CloseWithError(code, err.Error())
		} else {
			_ = conn.CloseWithError(wire.ErrProtocolError, "read CHAT_OPEN failed")
		}
		return
	}
	if openFrame.Type != wire.FrameChatOpen {
		_ = conn.CloseWithError(wire.ErrProtocolError, "expected CHAT_OPEN frame")
		return
	}

	sess := newSession(conn, peerPubKey, ctrl, chat)
	select {
	case e.acceptCh <- sess:
	case <-e.ctx.Done():
		_ = sess.Close(wire.ErrNormalClose, "endpoint closing")
	}
}

// Close shuts down the listener and transport cleanly.
func (e *Endpoint) Close() error {
	var err error
	e.closeOnce.Do(func() {
		e.cancel()
		if e.listener != nil {
			err = e.listener.Close()
		}
		if e.transport != nil {
			if tErr := e.transport.Close(); err == nil {
				err = tErr
			}
		}
		e.wg.Wait()
	})
	return err
}
