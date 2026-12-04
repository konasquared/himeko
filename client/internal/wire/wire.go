// Package wire defines Himeko v0.1 P2P stream types, frame constants,
// JSON message payloads, and length-prefixed framing helpers.
package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/quic-go/quic-go"
)

// ALPN is the TLS Application-Layer Protocol Negotiation identifier for Himeko v0.1.
const ALPN = "himeko/0.1"

// Stream type headers written as the first byte on each peer-initiated QUIC stream.
const (
	StreamControl byte = 0x01
	StreamChat    byte = 0x02
)

// Frame type identifiers for Control and Chat streams.
const (
	FrameHello    uint8 = 0x01
	FrameChatOpen uint8 = 0x10
	FrameChatMsg  uint8 = 0x11
	FrameChatAck  uint8 = 0x12
	FrameTyping   uint8 = 0x80
)

// MaxPayloadSize is the maximum allowed frame payload length in bytes (64 KiB).
const MaxPayloadSize = 65536

// Himeko QUIC application error codes (§3.4).
const (
	ErrNormalClose          quic.ApplicationErrorCode = 0x0000
	ErrProtocolError        quic.ApplicationErrorCode = 0x0101
	ErrIncompatibleEncoding quic.ApplicationErrorCode = 0x0102
	ErrFrameTooLarge        quic.ApplicationErrorCode = 0x0103
	ErrUnsupportedFrame     quic.ApplicationErrorCode = 0x0104
	ErrSessionSuperseded    quic.ApplicationErrorCode = 0x0105
)

// Frame represents a decoded wire frame with its type byte and raw payload bytes.
type Frame struct {
	Type    uint8
	Payload []byte
}

// ProtocolError is a typed error carrying the Himeko QUIC application error code.
type ProtocolError struct {
	Code   quic.ApplicationErrorCode
	Reason string
	Err    error
}

func (e *ProtocolError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("wire error 0x%04x (%s): %v", uint64(e.Code), e.Reason, e.Err)
	}
	return fmt.Sprintf("wire error 0x%04x (%s)", uint64(e.Code), e.Reason)
}

func (e *ProtocolError) Unwrap() error {
	return e.Err
}

// ErrorCode extracts the Himeko QUIC application error code from err if it is
// (or wraps) a *ProtocolError.
func ErrorCode(err error) (quic.ApplicationErrorCode, bool) {
	var pe *ProtocolError
	if errors.As(err, &pe) {
		return pe.Code, true
	}
	return 0, false
}

// HelloClient is the payload of a client's 0x01 HELLO frame (§3.5).
type HelloClient struct {
	Encodings    []string `json:"encodings"`
	Capabilities []string `json:"capabilities"`
}

// HelloServer is the payload of the server's 0x01 HELLO frame (§3.5).
type HelloServer struct {
	Encoding     string   `json:"encoding"`
	Capabilities []string `json:"capabilities"`
}

// ChatOpen is the payload of the client's 0x10 CHAT_OPEN frame (§3.6).
type ChatOpen struct{}

// ChatMsg is the payload of a 0x11 CHAT_MSG frame (§3.6).
type ChatMsg struct {
	ID        string `json:"id"`
	Seq       uint64 `json:"seq"`
	Timestamp int64  `json:"timestamp"`
	Body      string `json:"body"`
}

// ChatAck is the payload of a 0x12 CHAT_ACK frame (§3.6).
type ChatAck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// Typing is the payload of a 0x80 TYPING frame (§3.6).
type Typing struct {
	Active bool `json:"active"`
}

// WriteFrame writes a single 5-byte header + payload frame to w.
// It rejects payloads exceeding MaxPayloadSize with ErrFrameTooLarge.
func WriteFrame(w io.Writer, frameType uint8, payload []byte) error {
	if len(payload) > MaxPayloadSize {
		return &ProtocolError{
			Code:   ErrFrameTooLarge,
			Reason: fmt.Sprintf("payload size %d exceeds max %d", len(payload), MaxPayloadSize),
		}
	}
	buf := make([]byte, 5+len(payload))
	buf[0] = frameType
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

// WriteJSONFrame marshals v to JSON and writes it using WriteFrame.
func WriteJSONFrame(w io.Writer, frameType uint8, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return &ProtocolError{
			Code:   ErrProtocolError,
			Reason: "json marshal failed",
			Err:    err,
		}
	}
	return WriteFrame(w, frameType, data)
}

// ReadFrame reads the next known frame from r.
//
// It validates length <= MaxPayloadSize before allocating any payload buffer,
// rejects unknown critical frames (0x00..0x7F) with ErrUnsupportedFrame,
// discards unknown optional frames (0x80..0xFF) after checking length <= MaxPayloadSize,
// and validates UTF-8, JSON syntax, and required fields for known frames (ErrProtocolError).
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return Frame{}, err
		}
		frameType := hdr[0]
		length := binary.BigEndian.Uint32(hdr[1:5])

		// Validate length BEFORE allocating any payload buffer.
		if length > MaxPayloadSize {
			return Frame{}, &ProtocolError{
				Code:   ErrFrameTooLarge,
				Reason: fmt.Sprintf("frame 0x%02x payload length %d exceeds max %d", frameType, length, MaxPayloadSize),
			}
		}

		if !isKnownFrame(frameType) {
			if frameType <= 0x7F {
				return Frame{}, &ProtocolError{
					Code:   ErrUnsupportedFrame,
					Reason: fmt.Sprintf("unsupported critical frame type 0x%02x", frameType),
				}
			}
			// Optional/ignorable extension range (0x80..0xFF): read and discard length bytes.
			if err := discardExact(r, int64(length)); err != nil {
				return Frame{}, err
			}
			continue
		}

		payload := make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}

		if err := validateKnownFrame(frameType, payload); err != nil {
			return Frame{}, err
		}

		return Frame{Type: frameType, Payload: payload}, nil
	}
}

func isKnownFrame(frameType uint8) bool {
	switch frameType {
	case FrameHello, FrameChatOpen, FrameChatMsg, FrameChatAck, FrameTyping:
		return true
	default:
		return false
	}
}

func discardExact(r io.Reader, n int64) error {
	if n == 0 {
		return nil
	}
	written, err := io.CopyN(io.Discard, r, n)
	if err != nil {
		return err
	}
	if written != n {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func validateKnownFrame(frameType uint8, payload []byte) error {
	if !utf8.Valid(payload) {
		return &ProtocolError{
			Code:   ErrProtocolError,
			Reason: "payload is not valid UTF-8",
		}
	}

	// Ensure payload is a JSON object for all v0.1 frames.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return &ProtocolError{
			Code:   ErrProtocolError,
			Reason: "payload is not a valid JSON object",
			Err:    err,
		}
	}

	switch frameType {
	case FrameHello:
		// HelloClient uses "encodings", HelloServer uses "encoding".
		_, hasEncodings := fields["encodings"]
		_, hasEncoding := fields["encoding"]
		if !hasEncodings && !hasEncoding {
			return &ProtocolError{
				Code:   ErrProtocolError,
				Reason: "HELLO frame missing encoding/encodings field",
			}
		}
		if hasEncodings {
			if _, err := DecodeHelloClient(payload); err != nil {
				return err
			}
		}
		if hasEncoding {
			if _, err := DecodeHelloServer(payload); err != nil {
				return err
			}
		}
	case FrameChatOpen:
		// Any valid JSON object is accepted (typically "{}").
	case FrameChatMsg:
		if _, err := DecodeChatMsg(payload); err != nil {
			return err
		}
	case FrameChatAck:
		if _, err := DecodeChatAck(payload); err != nil {
			return err
		}
	case FrameTyping:
		if _, err := DecodeTyping(payload); err != nil {
			return err
		}
	}

	return nil
}

func hasNonNullField(fields map[string]json.RawMessage, name string) bool {
	raw, ok := fields[name]
	if !ok {
		return false
	}
	return !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// DecodeHelloClient decodes and validates a client HELLO payload.
func DecodeHelloClient(payload []byte) (HelloClient, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return HelloClient{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid HELLO JSON", Err: err}
	}
	if !hasNonNullField(fields, "encodings") {
		return HelloClient{}, &ProtocolError{Code: ErrProtocolError, Reason: "client HELLO missing encodings"}
	}
	var msg HelloClient
	if err := json.Unmarshal(payload, &msg); err != nil {
		return HelloClient{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid client HELLO fields", Err: err}
	}
	if len(msg.Encodings) == 0 {
		return HelloClient{}, &ProtocolError{Code: ErrProtocolError, Reason: "client HELLO encodings must be non-empty"}
	}
	return msg, nil
}

// DecodeHelloServer decodes and validates a server HELLO payload.
func DecodeHelloServer(payload []byte) (HelloServer, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return HelloServer{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid server HELLO JSON", Err: err}
	}
	if !hasNonNullField(fields, "encoding") {
		return HelloServer{}, &ProtocolError{Code: ErrProtocolError, Reason: "server HELLO missing encoding"}
	}
	var msg HelloServer
	if err := json.Unmarshal(payload, &msg); err != nil {
		return HelloServer{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid server HELLO fields", Err: err}
	}
	if msg.Encoding == "" {
		return HelloServer{}, &ProtocolError{Code: ErrProtocolError, Reason: "server HELLO encoding must be non-empty"}
	}
	return msg, nil
}

// DecodeChatMsg decodes and validates a CHAT_MSG payload.
func DecodeChatMsg(payload []byte) (ChatMsg, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return ChatMsg{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid CHAT_MSG JSON", Err: err}
	}
	for _, req := range []string{"id", "seq", "timestamp", "body"} {
		if !hasNonNullField(fields, req) {
			return ChatMsg{}, &ProtocolError{Code: ErrProtocolError, Reason: "CHAT_MSG missing required field " + req}
		}
	}
	var msg ChatMsg
	if err := json.Unmarshal(payload, &msg); err != nil {
		return ChatMsg{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid CHAT_MSG fields", Err: err}
	}
	if msg.ID == "" {
		return ChatMsg{}, &ProtocolError{Code: ErrProtocolError, Reason: "CHAT_MSG id must be non-empty"}
	}
	if msg.Seq == 0 {
		return ChatMsg{}, &ProtocolError{Code: ErrProtocolError, Reason: "CHAT_MSG seq must be >= 1"}
	}
	return msg, nil
}

// DecodeChatAck decodes and validates a CHAT_ACK payload.
func DecodeChatAck(payload []byte) (ChatAck, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return ChatAck{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid CHAT_ACK JSON", Err: err}
	}
	for _, req := range []string{"id", "status"} {
		if !hasNonNullField(fields, req) {
			return ChatAck{}, &ProtocolError{Code: ErrProtocolError, Reason: "CHAT_ACK missing required field " + req}
		}
	}
	var msg ChatAck
	if err := json.Unmarshal(payload, &msg); err != nil {
		return ChatAck{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid CHAT_ACK fields", Err: err}
	}
	if msg.ID == "" {
		return ChatAck{}, &ProtocolError{Code: ErrProtocolError, Reason: "CHAT_ACK id must be non-empty"}
	}
	if msg.Status != "delivered" && msg.Status != "read" {
		return ChatAck{}, &ProtocolError{Code: ErrProtocolError, Reason: "CHAT_ACK status must be delivered or read"}
	}
	return msg, nil
}

// DecodeTyping decodes and validates a TYPING payload.
func DecodeTyping(payload []byte) (Typing, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return Typing{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid TYPING JSON", Err: err}
	}
	if !hasNonNullField(fields, "active") {
		return Typing{}, &ProtocolError{Code: ErrProtocolError, Reason: "TYPING missing required field active"}
	}
	var msg Typing
	if err := json.Unmarshal(payload, &msg); err != nil {
		return Typing{}, &ProtocolError{Code: ErrProtocolError, Reason: "invalid TYPING fields", Err: err}
	}
	return msg, nil
}
