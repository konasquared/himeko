"""Tests for canonical encoding, Ed25519 verification, and input normalization."""

from __future__ import annotations

import struct
import unittest

from himeko_dir.crypto import (
    DOMAIN_ANSWER,
    DOMAIN_CONTACT_ACCEPT,
    DOMAIN_CONTACT_REQ,
    DOMAIN_KEY_ROTATE,
    DOMAIN_OFFER,
    DOMAIN_REGISTER,
    DOMAIN_REJECT,
    DOMAIN_WS_AUTH,
    answer_sign_input,
    b64_decode_exact,
    b64_encode,
    cand_enc,
    contact_accept_sign_input,
    contact_req_sign_input,
    generate_keypair,
    key_rotate_sign_input,
    lp,
    normalize_origin,
    normalize_username,
    offer_sign_input,
    register_sign_input,
    reject_sign_input,
    sign_ed25519,
    sign_input,
    uint64_be,
    verify_ed25519,
    ws_auth_sign_input,
)


class CryptoTests(unittest.TestCase):
    def test_normalize_username(self) -> None:
        self.assertEqual(normalize_username("Alice_01-a.b"), "alice_01-a.b")
        self.assertEqual(normalize_username("abc"), "abc")
        self.assertEqual(normalize_username("a" * 32), "a" * 32)
        for bad in ["", "ab", "a" * 33, "alice!", "al ice", "äbc", "alice\n"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_username(bad)

    def test_normalize_origin(self) -> None:
        self.assertEqual(normalize_origin("HTTP://127.0.0.1:8000/"), "http://127.0.0.1:8000")
        self.assertEqual(normalize_origin("https://Dir.Example.COM:443/"), "https://dir.example.com")
        self.assertEqual(normalize_origin("http://Example.com:80"), "http://example.com")
        self.assertEqual(normalize_origin("https://dir.example.com:8443"), "https://dir.example.com:8443")
        self.assertEqual(normalize_origin("http://[::1]:8000/"), "http://[::1]:8000")
        for bad in [
            "",
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com/path",
            "https://example.com?a=1",
            "https://example.com#frag",
            " https://example.com",
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_origin(bad)

    def test_base64_exact(self) -> None:
        raw = bytes(range(32))
        enc = b64_encode(raw)
        self.assertTrue(enc.endswith("="))
        self.assertEqual(b64_decode_exact(enc, 32), raw)
        with self.assertRaises(ValueError):
            b64_decode_exact(enc.rstrip("="), 32)
        with self.assertRaises(ValueError):
            b64_decode_exact(enc, 31)
        with self.assertRaises(ValueError):
            b64_decode_exact("not*valid*b64", None)

    def test_lp_sign_input_and_cand_enc_known_answer(self) -> None:
        self.assertEqual(lp(b"abc"), b"\x00\x00\x00\x03abc")
        self.assertEqual(uint64_be(1733349284), struct.pack(">Q", 1733349284))

        si = sign_input("hi", b"\x01\x02")
        self.assertEqual(si, b"\x00\x00\x00\x02hi\x00\x00\x00\x02\x01\x02")

        candidates = [
            {
                "kind": "host",
                "ip": "127.0.0.1",
                "port": 51234,
                "priority": 2122260223,
                "foundation": "1",
            }
        ]
        ce = cand_enc(candidates)
        expected_ce = (
            struct.pack(">I", 1)
            + lp(b"host")
            + lp(b"127.0.0.1")
            + struct.pack(">HI", 51234, 2122260223)
            + lp(b"1")
        )
        self.assertEqual(ce, expected_ce)

        offer_msg = offer_sign_input(
            "http://127.0.0.1:8000",
            "sess-1",
            "alice",
            "bob",
            1733349284,
            "ufrag123",
            "pwd12345678901234567890",
            candidates,
        )
        self.assertTrue(offer_msg.startswith(lp(DOMAIN_OFFER.encode("utf-8"))))
        self.assertTrue(offer_msg.endswith(lp(expected_ce)))

    def test_all_eight_domains_sign_and_verify(self) -> None:
        priv, pub = generate_keypair()
        _, pub2 = generate_keypair()
        nonce = b"\xaa" * 32
        origin = "https://dir.example.com"
        ts = 1733349284

        messages = [
            (DOMAIN_REGISTER, register_sign_input(origin, "alice", pub, nonce)),
            (DOMAIN_WS_AUTH, ws_auth_sign_input(origin, "alice", pub, nonce)),
            (DOMAIN_KEY_ROTATE, key_rotate_sign_input(origin, "alice", pub, pub2, ts)),
            (DOMAIN_CONTACT_REQ, contact_req_sign_input(origin, "req-1", "alice", "bob", ts)),
            (DOMAIN_CONTACT_ACCEPT, contact_accept_sign_input(origin, "req-1", "bob", "alice", ts)),
            (DOMAIN_OFFER, offer_sign_input(origin, "s1", "alice", "bob", ts, "u", "p" * 22, [])),
            (DOMAIN_ANSWER, answer_sign_input(origin, "s1", "bob", "alice", ts, "u", "p" * 22, [])),
            (DOMAIN_REJECT, reject_sign_input(origin, "s1", "bob", "alice", ts, "busy")),
        ]
        for domain, msg in messages:
            with self.subTest(domain=domain):
                self.assertTrue(msg.startswith(lp(domain.encode("utf-8"))))
                sig = sign_ed25519(priv, msg)
                self.assertTrue(verify_ed25519(pub, msg, sig))
                self.assertFalse(verify_ed25519(pub2, msg, sig))
                self.assertFalse(verify_ed25519(pub, msg + b"\x00", sig))


if __name__ == "__main__":
    unittest.main()
