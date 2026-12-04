package p2p

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"

	"himeko/client/internal/wire"
)

// EventKind identifies the kind of SessionEvent delivered on Session.Incoming().
type EventKind int

const (
	EventChatMsg EventKind = iota + 1
	EventChatAck
	EventTyping
	EventClosed
)

// SessionEvent represents an incoming chat frame or connection termination event.
type SessionEvent struct {
	Kind      EventKind
	Msg       *wire.ChatMsg
	Ack       *wire.ChatAck
	Typing    *wire.Typing
	CloseCode quic.ApplicationErrorCode
	CloseErr  error
}

// Session represents an authenticated, negotiated Himeko v0.1 P2P session.
type Session struct {
	conn       *quic.Conn
	peerPubKey ed25519.PublicKey
	ctrlStream *quic.Stream
	chatStream *quic.Stream

	writeMu sync.Mutex

	incomingCh chan SessionEvent
	ctx        context.Context
	cancel     context.CancelFunc

	closeOnce sync.Once
	closedCh  chan struct{}

	hasLocalCode atomic.Bool
	localCode    atomic.Uint64

	wg sync.WaitGroup
}

func newSession(conn *quic.Conn, peerPubKey ed25519.PublicKey, ctrlStream, chatStream *quic.Stream) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		conn:       conn,
		peerPubKey: append(ed25519.PublicKey(nil), peerPubKey...),
		ctrlStream: ctrlStream,
		chatStream: chatStream,
		incomingCh: make(chan SessionEvent, 128),
		ctx:        ctx,
		cancel:     cancel,
		closedCh:   make(chan struct{}),
	}

	s.wg.Add(4)
	go s.readChatLoop()
	go s.readControlLoop()
	go s.acceptExtraBidiStreamsLoop()
	go s.acceptExtraUniStreamsLoop()

	return s
}

// PeerPubKey returns a copy of the authenticated peer's 32-byte Ed25519 public key.
func (s *Session) PeerPubKey() ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(s.peerPubKey))
	copy(out, s.peerPubKey)
	return out
}

// LocalAddr returns the local network address of the underlying QUIC connection.
func (s *Session) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

// RemoteAddr returns the remote network address of the underlying QUIC connection.
func (s *Session) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// Incoming returns the channel of incoming chat messages, acknowledgements,
// typing indicators, and connection closure events.
func (s *Session) Incoming() <-chan SessionEvent {
	return s.incomingCh
}

// SendMessage writes a 0x11 CHAT_MSG frame on the Chat stream.
func (s *Session) SendMessage(msg wire.ChatMsg) error {
	if msg.ID == "" {
		return &wire.ProtocolError{Code: wire.ErrProtocolError, Reason: "CHAT_MSG id must be non-empty"}
	}
	if msg.Seq == 0 {
		return &wire.ProtocolError{Code: wire.ErrProtocolError, Reason: "CHAT_MSG seq must be >= 1"}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return wire.WriteJSONFrame(s.chatStream, wire.FrameChatMsg, msg)
}

// SendAck writes a 0x12 CHAT_ACK frame on the Chat stream.
func (s *Session) SendAck(ack wire.ChatAck) error {
	if ack.ID == "" || (ack.Status != "delivered" && ack.Status != "read") {
		return &wire.ProtocolError{Code: wire.ErrProtocolError, Reason: "invalid CHAT_ACK"}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return wire.WriteJSONFrame(s.chatStream, wire.FrameChatAck, ack)
}

// SendTyping writes a 0x80 TYPING frame on the Chat stream.
func (s *Session) SendTyping(active bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return wire.WriteJSONFrame(s.chatStream, wire.FrameTyping, wire.Typing{Active: active})
}

// Close closes the QUIC connection with a Himeko application error code and reason (§3.4).
func (s *Session) Close(code quic.ApplicationErrorCode, reason string) error {
	err := s.closeWithError(code, reason)
	s.wg.Wait()
	return err
}

func (s *Session) closeWithError(code quic.ApplicationErrorCode, reason string) error {
	var err error
	s.closeOnce.Do(func() {
		s.localCode.Store(uint64(code))
		s.hasLocalCode.Store(true)
		close(s.closedCh)
		s.cancel()
		err = s.conn.CloseWithError(code, reason)
	})
	return err
}

func (s *Session) emitEvent(ev SessionEvent) {
	select {
	case s.incomingCh <- ev:
	case <-s.closedCh:
	}
}

func (s *Session) readChatLoop() {
	defer s.wg.Done()
	defer close(s.incomingCh)

	for {
		frame, err := wire.ReadFrame(s.chatStream)
		if err != nil {
			if code, ok := wire.ErrorCode(err); ok {
				_ = s.closeWithError(code, err.Error())
			}
			closeCode := extractCloseCode(err, s.hasLocalCode.Load(), quic.ApplicationErrorCode(s.localCode.Load()))
			select {
			case s.incomingCh <- SessionEvent{
				Kind:      EventClosed,
				CloseCode: closeCode,
				CloseErr:  err,
			}:
			default:
			}
			return
		}

		switch frame.Type {
		case wire.FrameChatMsg:
			msg, err := wire.DecodeChatMsg(frame.Payload)
			if err != nil {
				_ = s.closeWithError(wire.ErrProtocolError, err.Error())
				continue
			}
			s.emitEvent(SessionEvent{Kind: EventChatMsg, Msg: &msg})
		case wire.FrameChatAck:
			ack, err := wire.DecodeChatAck(frame.Payload)
			if err != nil {
				_ = s.closeWithError(wire.ErrProtocolError, err.Error())
				continue
			}
			s.emitEvent(SessionEvent{Kind: EventChatAck, Ack: &ack})
		case wire.FrameTyping:
			tp, err := wire.DecodeTyping(frame.Payload)
			if err != nil {
				_ = s.closeWithError(wire.ErrProtocolError, err.Error())
				continue
			}
			s.emitEvent(SessionEvent{Kind: EventTyping, Typing: &tp})
		default:
			// Unexpected known frame (e.g. HELLO or duplicate CHAT_OPEN) on Chat stream.
			_ = s.closeWithError(wire.ErrProtocolError, "unexpected frame on chat stream")
		}
	}
}

func (s *Session) readControlLoop() {
	defer s.wg.Done()

	for {
		frame, err := wire.ReadFrame(s.ctrlStream)
		if err != nil {
			if code, ok := wire.ErrorCode(err); ok {
				_ = s.closeWithError(code, err.Error())
			}
			return
		}
		// In v0.1, no additional frames are expected on Control after HELLO.
		if frame.Type <= 0x7F {
			_ = s.closeWithError(wire.ErrProtocolError, "unexpected frame on control stream")
			return
		}
	}
}

func (s *Session) acceptExtraBidiStreamsLoop() {
	defer s.wg.Done()

	for {
		st, err := s.conn.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		var hdr [1]byte
		_, _ = io.ReadFull(st, hdr[:])
		// Duplicate 0x01/0x02 or unknown stream type byte immediately closes with 0x0101 PROTOCOL_ERROR (§3.2).
		_ = s.closeWithError(wire.ErrProtocolError, "unexpected or duplicate bidirectional stream")
		return
	}
}

func (s *Session) acceptExtraUniStreamsLoop() {
	defer s.wg.Done()

	for {
		_, err := s.conn.AcceptUniStream(s.ctx)
		if err != nil {
			return
		}
		_ = s.closeWithError(wire.ErrProtocolError, "unexpected unidirectional stream in v0.1")
		return
	}
}

func extractCloseCode(err error, hasLocal bool, localCode quic.ApplicationErrorCode) quic.ApplicationErrorCode {
	if hasLocal {
		return localCode
	}
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) {
		return appErr.ErrorCode
	}
	if code, ok := wire.ErrorCode(err); ok {
		return code
	}
	return wire.ErrNormalClose
}
