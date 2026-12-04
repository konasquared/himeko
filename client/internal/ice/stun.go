// Package ice implements STUN (RFC 5389), UDP socket demultiplexing
// (RFC 7983 / RFC 9000), ICE candidate gathering (host, srflx, mapped),
// and ICE connectivity checks & nomination (RFC 8445).
package ice

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
)

const (
	// MagicCookie is the fixed STUN magic cookie defined in RFC 5389 §6.
	MagicCookie uint32 = 0x2112A442
	// FingerprintXOR is XORed with CRC-32 for STUN FINGERPRINT (RFC 5389 §15.5).
	FingerprintXOR uint32 = 0x5354554E
	// STUNHeaderSize is the fixed 20-byte STUN header size.
	STUNHeaderSize = 20
)

// STUN message types (RFC 5389).
const (
	MsgBindingRequest  uint16 = 0x0001
	MsgBindingResponse uint16 = 0x0101
	MsgBindingError    uint16 = 0x0111
)

// STUN attribute types (RFC 5389 & RFC 8445).
const (
	AttrMappedAddress    uint16 = 0x0001
	AttrUsername         uint16 = 0x0006
	AttrMessageIntegrity uint16 = 0x0008
	AttrErrorCode        uint16 = 0x0009
	AttrXorMappedAddress uint16 = 0x0020
	AttrPriority         uint16 = 0x0024
	AttrUseCandidate     uint16 = 0x0025
	AttrFingerprint      uint16 = 0x8028
	AttrIceControlled    uint16 = 0x8029
	AttrIceControlling   uint16 = 0x802A
)

var (
	errSTUNTooShort       = errors.New("stun: packet shorter than 20 bytes")
	errSTUNBadHeader      = errors.New("stun: invalid header bits or magic cookie")
	errSTUNBadLength      = errors.New("stun: invalid message length")
	errSTUNTruncatedAttr  = errors.New("stun: truncated attribute")
	errSTUNBadFingerprint = errors.New("stun: fingerprint mismatch")
	errSTUNBadIntegrity   = errors.New("stun: message-integrity mismatch")
)

// STUNAttr represents a single decoded STUN TLV attribute.
type STUNAttr struct {
	Type   uint16
	Value  []byte
	offset int // byte offset of TLV header within the raw packet
}

// STUNMessage represents a parsed or constructed STUN message.
type STUNMessage struct {
	Type          uint16
	TransactionID [12]byte
	Attributes    []STUNAttr
	Raw           []byte
}

// NewTransactionID generates a cryptographically random 12-byte STUN transaction ID.
func NewTransactionID() ([12]byte, error) {
	var id [12]byte
	_, err := rand.Read(id[:])
	return id, err
}

// DecodeSTUN parses a raw STUN packet per RFC 5389.
func DecodeSTUN(raw []byte) (*STUNMessage, error) {
	if len(raw) < STUNHeaderSize {
		return nil, errSTUNTooShort
	}
	// Top 2 bits of STUN message must be 0b00.
	if raw[0]&0xC0 != 0 {
		return nil, errSTUNBadHeader
	}
	msgType := binary.BigEndian.Uint16(raw[0:2])
	msgLen := binary.BigEndian.Uint16(raw[2:4])
	cookie := binary.BigEndian.Uint32(raw[4:8])
	if cookie != MagicCookie {
		return nil, errSTUNBadHeader
	}
	if msgLen%4 != 0 || STUNHeaderSize+int(msgLen) > len(raw) {
		return nil, errSTUNBadLength
	}

	var txID [12]byte
	copy(txID[:], raw[8:20])

	total := STUNHeaderSize + int(msgLen)
	pkt := make([]byte, total)
	copy(pkt, raw[:total])

	var attrs []STUNAttr
	off := STUNHeaderSize
	for off < total {
		if off+4 > total {
			return nil, errSTUNTruncatedAttr
		}
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		paddedLen := (attrLen + 3) &^ 3
		if off+4+paddedLen > total {
			return nil, errSTUNTruncatedAttr
		}
		val := make([]byte, attrLen)
		copy(val, pkt[off+4:off+4+attrLen])
		attrs = append(attrs, STUNAttr{
			Type:   attrType,
			Value:  val,
			offset: off,
		})
		off += 4 + paddedLen
	}

	return &STUNMessage{
		Type:          msgType,
		TransactionID: txID,
		Attributes:    attrs,
		Raw:           pkt,
	}, nil
}

// VerifyFingerprint checks the FINGERPRINT attribute if present.
// If no FINGERPRINT attribute is present, it returns nil.
func (m *STUNMessage) VerifyFingerprint() error {
	for i, a := range m.Attributes {
		if a.Type == AttrFingerprint {
			if i != len(m.Attributes)-1 || len(a.Value) != 4 {
				return errSTUNBadFingerprint
			}
			got := binary.BigEndian.Uint32(a.Value)
			want := crc32.ChecksumIEEE(m.Raw[:a.offset]) ^ FingerprintXOR
			if got != want {
				return errSTUNBadFingerprint
			}
			return nil
		}
	}
	return nil
}

// VerifyMessageIntegrity verifies the HMAC-SHA1 MESSAGE-INTEGRITY attribute using password.
func (m *STUNMessage) VerifyMessageIntegrity(password string) error {
	for _, a := range m.Attributes {
		if a.Type != AttrMessageIntegrity {
			continue
		}
		if len(a.Value) != sha1.Size {
			return errSTUNBadIntegrity
		}
		// RFC 5389 §15.4: length in header covers up to and including MESSAGE-INTEGRITY (24 bytes).
		buf := make([]byte, a.offset)
		copy(buf, m.Raw[:a.offset])
		adjustedLen := uint16((a.offset - STUNHeaderSize) + 24)
		binary.BigEndian.PutUint16(buf[2:4], adjustedLen)

		mac := hmac.New(sha1.New, []byte(password))
		mac.Write(buf)
		expected := mac.Sum(nil)
		if !hmac.Equal(a.Value, expected) {
			return errSTUNBadIntegrity
		}
		return nil
	}
	return errSTUNBadIntegrity
}

// GetAttr returns the value of the first attribute with the given type.
func (m *STUNMessage) GetAttr(attrType uint16) ([]byte, bool) {
	for _, a := range m.Attributes {
		if a.Type == attrType {
			return a.Value, true
		}
	}
	return nil, false
}

// GetUsername returns the USERNAME attribute value.
func (m *STUNMessage) GetUsername() (string, bool) {
	v, ok := m.GetAttr(AttrUsername)
	if !ok {
		return "", false
	}
	return string(v), true
}

// GetPriority returns the PRIORITY attribute value.
func (m *STUNMessage) GetPriority() (uint32, bool) {
	v, ok := m.GetAttr(AttrPriority)
	if !ok || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

// HasUseCandidate reports whether the USE-CANDIDATE attribute is present.
func (m *STUNMessage) HasUseCandidate() bool {
	_, ok := m.GetAttr(AttrUseCandidate)
	return ok
}

// GetIceControlling returns the ICE-CONTROLLING tiebreaker value.
func (m *STUNMessage) GetIceControlling() (uint64, bool) {
	v, ok := m.GetAttr(AttrIceControlling)
	if !ok || len(v) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(v), true
}

// GetIceControlled returns the ICE-CONTROLLED tiebreaker value.
func (m *STUNMessage) GetIceControlled() (uint64, bool) {
	v, ok := m.GetAttr(AttrIceControlled)
	if !ok || len(v) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(v), true
}

// GetXorMappedAddress decodes XOR-MAPPED-ADDRESS (or falls back to MAPPED-ADDRESS).
func (m *STUNMessage) GetXorMappedAddress() (*net.UDPAddr, bool) {
	if v, ok := m.GetAttr(AttrXorMappedAddress); ok {
		if addr, err := decodeXorMappedAddr(v, m.TransactionID); err == nil {
			return addr, true
		}
	}
	if v, ok := m.GetAttr(AttrMappedAddress); ok {
		if addr, err := decodeMappedAddr(v); err == nil {
			return addr, true
		}
	}
	return nil, false
}

func decodeXorMappedAddr(v []byte, txID [12]byte) (*net.UDPAddr, error) {
	if len(v) < 4 {
		return nil, errors.New("stun: xor-mapped-address too short")
	}
	family := v[1]
	xport := binary.BigEndian.Uint16(v[2:4])
	port := int(xport ^ uint16(MagicCookie>>16))

	var cookieBytes [4]byte
	binary.BigEndian.PutUint32(cookieBytes[:], MagicCookie)

	switch family {
	case 0x01: // IPv4
		if len(v) != 8 {
			return nil, errors.New("stun: invalid IPv4 xor-mapped-address length")
		}
		ip := make(net.IP, net.IPv4len)
		for i := 0; i < 4; i++ {
			ip[i] = v[4+i] ^ cookieBytes[i]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	case 0x02: // IPv6
		if len(v) != 20 {
			return nil, errors.New("stun: invalid IPv6 xor-mapped-address length")
		}
		ip := make(net.IP, net.IPv6len)
		for i := 0; i < 4; i++ {
			ip[i] = v[4+i] ^ cookieBytes[i]
		}
		for i := 4; i < 16; i++ {
			ip[i] = v[4+i] ^ txID[i-4]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	default:
		return nil, fmt.Errorf("stun: unknown address family 0x%02x", family)
	}
}

func decodeMappedAddr(v []byte) (*net.UDPAddr, error) {
	if len(v) < 4 {
		return nil, errors.New("stun: mapped-address too short")
	}
	family := v[1]
	port := int(binary.BigEndian.Uint16(v[2:4]))
	switch family {
	case 0x01:
		if len(v) != 8 {
			return nil, errors.New("stun: invalid IPv4 mapped-address length")
		}
		ip := make(net.IP, net.IPv4len)
		copy(ip, v[4:8])
		return &net.UDPAddr{IP: ip, Port: port}, nil
	case 0x02:
		if len(v) != 20 {
			return nil, errors.New("stun: invalid IPv6 mapped-address length")
		}
		ip := make(net.IP, net.IPv6len)
		copy(ip, v[4:20])
		return &net.UDPAddr{IP: ip, Port: port}, nil
	default:
		return nil, fmt.Errorf("stun: unknown address family 0x%02x", family)
	}
}

func encodeXorMappedAddr(addr *net.UDPAddr, txID [12]byte) ([]byte, error) {
	if addr == nil {
		return nil, errors.New("stun: nil UDPAddr")
	}
	var cookieBytes [4]byte
	binary.BigEndian.PutUint32(cookieBytes[:], MagicCookie)
	xport := uint16(addr.Port) ^ uint16(MagicCookie>>16)

	if ip4 := addr.IP.To4(); ip4 != nil {
		out := make([]byte, 8)
		out[0] = 0
		out[1] = 0x01
		binary.BigEndian.PutUint16(out[2:4], xport)
		for i := 0; i < 4; i++ {
			out[4+i] = ip4[i] ^ cookieBytes[i]
		}
		return out, nil
	}
	ip16 := addr.IP.To16()
	if ip16 == nil {
		return nil, errors.New("stun: invalid IP address")
	}
	out := make([]byte, 20)
	out[0] = 0
	out[1] = 0x02
	binary.BigEndian.PutUint16(out[2:4], xport)
	for i := 0; i < 4; i++ {
		out[4+i] = ip16[i] ^ cookieBytes[i]
	}
	for i := 4; i < 16; i++ {
		out[4+i] = ip16[i] ^ txID[i-4]
	}
	return out, nil
}

// EncodeSTUN encodes a STUN message with the supplied attributes, optionally
// appending MESSAGE-INTEGRITY (if integrityPassword != "") and FINGERPRINT (if fingerprint is true).
func EncodeSTUN(msgType uint16, txID [12]byte, attrs []STUNAttr, integrityPassword string, fingerprint bool) []byte {
	buf := make([]byte, STUNHeaderSize, 128)
	binary.BigEndian.PutUint16(buf[0:2], msgType&0x3FFF)
	binary.BigEndian.PutUint32(buf[4:8], MagicCookie)
	copy(buf[8:20], txID[:])

	for _, a := range attrs {
		buf = appendSTUNAttr(buf, a.Type, a.Value)
	}

	if integrityPassword != "" {
		// Adjust length to include MESSAGE-INTEGRITY (4B header + 20B value = 24B).
		miLen := uint16((len(buf) - STUNHeaderSize) + 24)
		binary.BigEndian.PutUint16(buf[2:4], miLen)
		mac := hmac.New(sha1.New, []byte(integrityPassword))
		mac.Write(buf)
		buf = appendSTUNAttr(buf, AttrMessageIntegrity, mac.Sum(nil))
	}

	if fingerprint {
		// Adjust length to include FINGERPRINT (4B header + 4B value = 8B).
		fpLen := uint16((len(buf) - STUNHeaderSize) + 8)
		binary.BigEndian.PutUint16(buf[2:4], fpLen)
		crc := crc32.ChecksumIEEE(buf) ^ FingerprintXOR
		var fp [4]byte
		binary.BigEndian.PutUint32(fp[:], crc)
		buf = appendSTUNAttr(buf, AttrFingerprint, fp[:])
	}

	binary.BigEndian.PutUint16(buf[2:4], uint16(len(buf)-STUNHeaderSize))
	return buf
}

func appendSTUNAttr(buf []byte, attrType uint16, value []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], attrType)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(value)))
	buf = append(buf, hdr[:]...)
	buf = append(buf, value...)
	if pad := (4 - (len(value) % 4)) % 4; pad > 0 {
		buf = append(buf, make([]byte, pad)...)
	}
	return buf
}

// BuildBindingRequest creates a standard STUN Binding Request (with FINGERPRINT).
func BuildBindingRequest(txID [12]byte) []byte {
	return EncodeSTUN(MsgBindingRequest, txID, nil, "", true)
}

// BuildConnectivityCheckRequest creates an authenticated ICE STUN Binding Request.
func BuildConnectivityCheckRequest(
	txID [12]byte,
	username string,
	remotePwd string,
	priority uint32,
	controlling bool,
	tiebreaker uint64,
	useCandidate bool,
) []byte {
	var prioBuf [4]byte
	binary.BigEndian.PutUint32(prioBuf[:], priority)

	var tieBuf [8]byte
	binary.BigEndian.PutUint64(tieBuf[:], tiebreaker)

	attrs := []STUNAttr{
		{Type: AttrUsername, Value: []byte(username)},
		{Type: AttrPriority, Value: prioBuf[:]},
	}
	if controlling {
		attrs = append(attrs, STUNAttr{Type: AttrIceControlling, Value: tieBuf[:]})
	} else {
		attrs = append(attrs, STUNAttr{Type: AttrIceControlled, Value: tieBuf[:]})
	}
	if useCandidate {
		attrs = append(attrs, STUNAttr{Type: AttrUseCandidate})
	}
	return EncodeSTUN(MsgBindingRequest, txID, attrs, remotePwd, true)
}

// BuildBindingResponse creates a STUN Binding Success Response with XOR-MAPPED-ADDRESS,
// optional MESSAGE-INTEGRITY, and FINGERPRINT.
func BuildBindingResponse(txID [12]byte, mapped *net.UDPAddr, localPwd string) ([]byte, error) {
	xma, err := encodeXorMappedAddr(mapped, txID)
	if err != nil {
		return nil, err
	}
	attrs := []STUNAttr{
		{Type: AttrXorMappedAddress, Value: xma},
	}
	return EncodeSTUN(MsgBindingResponse, txID, attrs, localPwd, true), nil
}
