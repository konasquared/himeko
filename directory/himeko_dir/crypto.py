"""Cryptographic primitives, canonical signing encoding, and validation helpers."""

from __future__ import annotations

import base64
import binascii
import re
import struct
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")

DOMAIN_REGISTER = "himeko-register-v0.1"
DOMAIN_WS_AUTH = "himeko-ws-auth-v0.1"
DOMAIN_KEY_ROTATE = "himeko-key-rotate-v0.1"
DOMAIN_CONTACT_REQ = "himeko-contact-req-v0.1"
DOMAIN_CONTACT_ACCEPT = "himeko-contact-accept-v0.1"
DOMAIN_OFFER = "himeko-offer-v0.1"
DOMAIN_ANSWER = "himeko-answer-v0.1"
DOMAIN_REJECT = "himeko-reject-v0.1"


def normalize_username(username: str) -> str:
    """Validate and lowercase a Himeko username (3-32 ASCII chars [a-z0-9._-])."""
    if not isinstance(username, str) or not username.isascii():
        raise ValueError("username must be an ASCII string")
    lowered = username.lower()
    if not USERNAME_RE.fullmatch(lowered):
        raise ValueError("username must be 3-32 chars matching ^[a-z0-9._-]+$")
    return lowered


def normalize_origin(origin: str) -> str:
    """Normalize a directory origin to scheme://lowercase-host[:non-default-port]."""
    if not isinstance(origin, str) or not origin or origin != origin.strip():
        raise ValueError("origin must be a non-empty URL without surrounding whitespace")
    parsed = urlsplit(origin)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("origin scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("origin must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("origin must not contain query or fragment")
    if parsed.path not in ("", "/"):
        raise ValueError("origin must not contain a path")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("origin must include a host")
    hostname = hostname.lower()
    port = parsed.port  # raises ValueError on invalid port
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host_part}"
    return f"{scheme}://{host_part}:{port}"


def b64_encode(data: bytes) -> str:
    """Encode raw bytes using standard base64 with '=' padding."""
    return base64.b64encode(data).decode("ascii")


def b64_decode_exact(
    value: str,
    expected_len: int | None = None,
    field_name: str = "value",
) -> bytes:
    """Decode standard padded base64 strictly and optionally verify exact byte length."""
    if not isinstance(value, str) or not value or not value.isascii():
        raise ValueError(f"{field_name} must be a non-empty ASCII base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{field_name} is not valid standard base64") from exc
    if b64_encode(raw) != value:
        raise ValueError(f"{field_name} is not canonically padded standard base64")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"{field_name} must decode to exactly {expected_len} bytes")
    return raw


def lp(field: bytes) -> bytes:
    """Length-prefix a byte field with a 4-byte big-endian unsigned integer."""
    return struct.pack(">I", len(field)) + field


def uint64_be(value: int) -> bytes:
    """Encode a non-negative integer as 8 big-endian bytes."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << 64):
        raise ValueError("timestamp/uint64 must be an integer in [0, 2^64)")
    return struct.pack(">Q", value)


def _field_bytes(field: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(field, str):
        return field.encode("utf-8")
    if isinstance(field, (bytes, bytearray, memoryview)):
        return bytes(field)
    raise TypeError(f"unsupported sign_input field type: {type(field).__name__}")


def sign_input(*fields: bytes | bytearray | memoryview | str) -> bytes:
    """Encode ordered fields using Himeko canonical length-prefixed encoding."""
    return b"".join(lp(_field_bytes(f)) for f in fields)


def _cand_field(candidate: Mapping[str, Any] | Any, name: str) -> Any:
    if isinstance(candidate, Mapping):
        return candidate[name]
    return getattr(candidate, name)


def cand_enc(candidates: Sequence[Mapping[str, Any] | Any]) -> bytes:
    """Encode ICE candidate list per §2.6 CAND_ENC specification."""
    buf = bytearray(struct.pack(">I", len(candidates)))
    for c in candidates:
        kind = _cand_field(c, "kind")
        ip = _cand_field(c, "ip")
        port = _cand_field(c, "port")
        priority = _cand_field(c, "priority")
        foundation = _cand_field(c, "foundation")

        if not isinstance(kind, str) or not isinstance(ip, str) or not isinstance(foundation, str):
            raise ValueError("candidate kind, ip, and foundation must be strings")
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("candidate port must be uint16")
        if (
            isinstance(priority, bool)
            or not isinstance(priority, int)
            or not (0 <= priority <= 0xFFFFFFFF)
        ):
            raise ValueError("candidate priority must be uint32")

        buf.extend(lp(kind.encode("utf-8")))
        buf.extend(lp(ip.encode("utf-8")))
        buf.extend(struct.pack(">HI", port, priority))
        buf.extend(lp(foundation.encode("utf-8")))
    return bytes(buf)


def register_sign_input(
    origin: str,
    username: str,
    raw_pubkey: bytes,
    raw_nonce: bytes,
) -> bytes:
    return sign_input(DOMAIN_REGISTER, origin, username, raw_pubkey, raw_nonce)


def ws_auth_sign_input(
    origin: str,
    username: str,
    raw_pubkey: bytes,
    raw_nonce: bytes,
) -> bytes:
    return sign_input(DOMAIN_WS_AUTH, origin, username, raw_pubkey, raw_nonce)


def key_rotate_sign_input(
    origin: str,
    username: str,
    old_pubkey_raw: bytes,
    new_pubkey_raw: bytes,
    timestamp: int,
) -> bytes:
    return sign_input(
        DOMAIN_KEY_ROTATE,
        origin,
        username,
        old_pubkey_raw,
        new_pubkey_raw,
        uint64_be(timestamp),
    )


def contact_req_sign_input(
    origin: str,
    request_id: str,
    from_user: str,
    to_user: str,
    timestamp: int,
) -> bytes:
    return sign_input(
        DOMAIN_CONTACT_REQ,
        origin,
        request_id,
        from_user,
        to_user,
        uint64_be(timestamp),
    )


def contact_accept_sign_input(
    origin: str,
    request_id: str,
    from_user: str,
    to_user: str,
    timestamp: int,
) -> bytes:
    return sign_input(
        DOMAIN_CONTACT_ACCEPT,
        origin,
        request_id,
        from_user,
        to_user,
        uint64_be(timestamp),
    )


def offer_sign_input(
    origin: str,
    session_id: str,
    from_user: str,
    to_user: str,
    timestamp: int,
    ice_ufrag: str,
    ice_pwd: str,
    candidates: Sequence[Mapping[str, Any] | Any],
) -> bytes:
    return sign_input(
        DOMAIN_OFFER,
        origin,
        session_id,
        from_user,
        to_user,
        uint64_be(timestamp),
        ice_ufrag,
        ice_pwd,
        cand_enc(candidates),
    )


def answer_sign_input(
    origin: str,
    session_id: str,
    from_user: str,
    to_user: str,
    timestamp: int,
    ice_ufrag: str,
    ice_pwd: str,
    candidates: Sequence[Mapping[str, Any] | Any],
) -> bytes:
    return sign_input(
        DOMAIN_ANSWER,
        origin,
        session_id,
        from_user,
        to_user,
        uint64_be(timestamp),
        ice_ufrag,
        ice_pwd,
        cand_enc(candidates),
    )


def reject_sign_input(
    origin: str,
    session_id: str,
    from_user: str,
    to_user: str,
    timestamp: int,
    reason: str,
) -> bytes:
    return sign_input(
        DOMAIN_REJECT,
        origin,
        session_id,
        from_user,
        to_user,
        uint64_be(timestamp),
        reason,
    )


def verify_ed25519(raw_pubkey: bytes, message: bytes, raw_sig: bytes) -> bool:
    """Verify an Ed25519 signature over raw bytes."""
    if len(raw_pubkey) != 32 or len(raw_sig) != 64:
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(raw_pubkey)
        key.verify(raw_sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 (raw_private_32B, raw_public_32B) keypair."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_raw, pub_raw


def sign_ed25519(raw_privkey: bytes, message: bytes) -> bytes:
    """Sign a message with a 32-byte raw Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(raw_privkey)
    return priv.sign(message)
