package wire

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/quic-go/quic-go"
)

func TestConstants(t *testing.T) {
	if ALPN != "himeko/0.1" {
		t.Fatalf("unexpected ALPN: %q", ALPN)
	}
	if StreamControl != 0x01 || StreamChat != 0x02 {
		t.Fatalf("unexpected stream types: %x %x", StreamControl, StreamChat)
	}
	if FrameHello != 0x01 || FrameChatOpen != 0x10 || FrameChatMsg != 0x11 || FrameChatAck != 0x12 || FrameTyping != 0x80 {
		t.Fatalf("unexpected frame types")
	}
	if MaxPayloadSize != 65536 {
		t.Fatalf("unexpected MaxPayloadSize: %d", MaxPayloadSize)
	}
	if ErrNormalClose != 0x0000 ||
		ErrProtocolError != 0x0101 ||
		ErrIncompatibleEncoding != 0x0102 ||
		ErrFrameTooLarge != 0x0103 ||
		ErrUnsupportedFrame != 0x0104 ||
		ErrSessionSuperseded != 0x0105 {
		t.Fatalf("unexpected error codes")
	}
}

func TestRoundTripKnownFrames(t *testing.T) {
	var buf bytes.Buffer

	hc := HelloClient{Encodings: []string{"json"}, Capabilities: []string{"text"}}
	hs := HelloServer{Encoding: "json", Capabilities: []string{"text"}}
	co := ChatOpen{}
	cm := ChatMsg{ID: "550e8400-e29b-41d4-a716-446655440000", Seq: 1, Timestamp: 1733349284123, Body: "hello world"}
	ca := ChatAck{ID: cm.ID, Status: "delivered"}
	tp := Typing{Active: true}

	for _, tc := range []struct {
		typ uint8
		val any
	}{
		{FrameHello, hc},
		{FrameHello, hs},
		{FrameChatOpen, co},
		{FrameChatMsg, cm},
		{FrameChatAck, ca},
		{FrameTyping, tp},
	} {
		if err := WriteJSONFrame(&buf, tc.typ, tc.val); err != nil {
			t.Fatalf("WriteJSONFrame(0x%02x): %v", tc.typ, err)
		}
	}

	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame hello client: %v", err)
	}
	gotHC, err := DecodeHelloClient(f.Payload)
	if err != nil || len(gotHC.Encodings) != 1 || gotHC.Encodings[0] != "json" {
		t.Fatalf("DecodeHelloClient = %+v, err=%v", gotHC, err)
	}

	f, err = ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame hello server: %v", err)
	}
	gotHS, err := DecodeHelloServer(f.Payload)
	if err != nil || gotHS.Encoding != "json" {
		t.Fatalf("DecodeHelloServer = %+v, err=%v", gotHS, err)
	}

	f, err = ReadFrame(&buf)
	if err != nil || f.Type != FrameChatOpen {
		t.Fatalf("ReadFrame chat open: f=%+v err=%v", f, err)
	}

	f, err = ReadFrame(&buf)
	if err != nil || f.Type != FrameChatMsg {
		t.Fatalf("ReadFrame chat msg: f=%+v err=%v", f, err)
	}
	gotCM, err := DecodeChatMsg(f.Payload)
	if err != nil || gotCM != cm {
		t.Fatalf("DecodeChatMsg = %+v, err=%v", gotCM, err)
	}

	f, err = ReadFrame(&buf)
	if err != nil || f.Type != FrameChatAck {
		t.Fatalf("ReadFrame chat ack: f=%+v err=%v", f, err)
	}
	gotCA, err := DecodeChatAck(f.Payload)
	if err != nil || gotCA != ca {
		t.Fatalf("DecodeChatAck = %+v, err=%v", gotCA, err)
	}

	f, err = ReadFrame(&buf)
	if err != nil || f.Type != FrameTyping {
		t.Fatalf("ReadFrame typing: f=%+v err=%v", f, err)
	}
	gotTP, err := DecodeTyping(f.Payload)
	if err != nil || !gotTP.Active {
		t.Fatalf("DecodeTyping = %+v, err=%v", gotTP, err)
	}
}

func TestWriteFrameMaxPayloadLimit(t *testing.T) {
	var buf bytes.Buffer
	maxBody := strings.Repeat("a", MaxPayloadSize-len(`{"id":"1","seq":1,"timestamp":1,"body":""}`))
	msg := ChatMsg{ID: "1", Seq: 1, Timestamp: 1, Body: maxBody}
	if err := WriteJSONFrame(&buf, FrameChatMsg, msg); err != nil {
		t.Fatalf("expected max-size frame to succeed, got %v", err)
	}
	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame max size: %v", err)
	}
	if len(f.Payload) != MaxPayloadSize {
		t.Fatalf("expected payload len %d, got %d", MaxPayloadSize, len(f.Payload))
	}

	oversize := make([]byte, MaxPayloadSize+1)
	err = WriteFrame(&buf, FrameChatMsg, oversize)
	assertErrorCode(t, err, ErrFrameTooLarge)
}

func TestReadFrameRejectsOversizeBeforeAllocating(t *testing.T) {
	// Only 5-byte header with 0xFFFFFFFF length and NO payload bytes.
	var hdr [5]byte
	hdr[0] = FrameChatMsg
	binary.BigEndian.PutUint32(hdr[1:5], 0xFFFFFFFF)

	_, err := ReadFrame(bytes.NewReader(hdr[:]))
	assertErrorCode(t, err, ErrFrameTooLarge)

	// Also check unknown optional frame exceeding MaxPayloadSize.
	hdr[0] = 0x99
	binary.BigEndian.PutUint32(hdr[1:5], MaxPayloadSize+1)
	_, err = ReadFrame(bytes.NewReader(hdr[:]))
	assertErrorCode(t, err, ErrFrameTooLarge)
}

func TestReadFrameUnknownCriticalAndOptional(t *testing.T) {
	// Unknown critical frame (0x00..0x7F) must fail with ErrUnsupportedFrame.
	for _, ft := range []uint8{0x00, 0x02, 0x1F, 0x7F} {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, ft, []byte(`{}`)); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
		_, err := ReadFrame(&buf)
		assertErrorCode(t, err, ErrUnsupportedFrame)
	}

	// Unknown optional frame (0x81..0xFF) must be read, discarded, and followed by next frame.
	var buf bytes.Buffer
	if err := WriteFrame(&buf, 0x81, []byte("ignored-binary-or-text-\xff")); err != nil {
		t.Fatalf("WriteFrame optional 0x81: %v", err)
	}
	if err := WriteFrame(&buf, 0xFF, make([]byte, 1024)); err != nil {
		t.Fatalf("WriteFrame optional 0xFF: %v", err)
	}
	want := ChatMsg{ID: "msg-2", Seq: 2, Timestamp: 100, Body: "after optional"}
	if err := WriteJSONFrame(&buf, FrameChatMsg, want); err != nil {
		t.Fatalf("WriteJSONFrame: %v", err)
	}

	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame after optional frames: %v", err)
	}
	if f.Type != FrameChatMsg {
		t.Fatalf("expected FrameChatMsg, got 0x%02x", f.Type)
	}
	got, err := DecodeChatMsg(f.Payload)
	if err != nil || got != want {
		t.Fatalf("got=%+v err=%v", got, err)
	}

	// Optional frame followed by EOF returns io.EOF.
	var eofBuf bytes.Buffer
	_ = WriteFrame(&eofBuf, 0x90, []byte("skip"))
	_, err = ReadFrame(&eofBuf)
	if err != io.EOF {
		t.Fatalf("expected io.EOF after discarding trailing optional frame, got %v", err)
	}
}

func TestReadFrameValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		typ     uint8
		payload []byte
	}{
		{"invalid_utf8", FrameChatMsg, []byte{0xff, 0xfe, 0xfd}},
		{"invalid_json", FrameChatMsg, []byte(`{bad json`)},
		{"json_array", FrameChatOpen, []byte(`[]`)},
		{"json_null", FrameChatOpen, []byte(`null`)},
		{"msg_missing_id", FrameChatMsg, []byte(`{"seq":1,"timestamp":1,"body":"hi"}`)},
		{"msg_empty_id", FrameChatMsg, []byte(`{"id":"","seq":1,"timestamp":1,"body":"hi"}`)},
		{"msg_zero_seq", FrameChatMsg, []byte(`{"id":"1","seq":0,"timestamp":1,"body":"hi"}`)},
		{"msg_missing_body", FrameChatMsg, []byte(`{"id":"1","seq":1,"timestamp":1}`)},
		{"msg_null_body", FrameChatMsg, []byte(`{"id":"1","seq":1,"timestamp":1,"body":null}`)},
		{"ack_missing_status", FrameChatAck, []byte(`{"id":"1"}`)},
		{"ack_bad_status", FrameChatAck, []byte(`{"id":"1","status":"sent"}`)},
		{"typing_missing_active", FrameTyping, []byte(`{}`)},
		{"typing_null_active", FrameTyping, []byte(`{"active":null}`)},
		{"hello_empty_obj", FrameHello, []byte(`{}`)},
		{"hello_empty_encodings", FrameHello, []byte(`{"encodings":[]}`)},
		{"hello_empty_encoding", FrameHello, []byte(`{"encoding":""}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tc.typ, tc.payload); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}
			_, err := ReadFrame(&buf)
			assertErrorCode(t, err, ErrProtocolError)
		})
	}
}

func assertErrorCode(t *testing.T, err error, want quic.ApplicationErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with code 0x%04x, got nil", uint64(want))
	}
	got, ok := ErrorCode(err)
	if !ok {
		t.Fatalf("expected ProtocolError, got %T: %v", err, err)
	}
	if got != want {
		t.Fatalf("expected error code 0x%04x, got 0x%04x (%v)", uint64(want), uint64(got), err)
	}
}
