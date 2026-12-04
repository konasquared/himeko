"""Integration and unit tests for the FastAPI directory server and CLI."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from himeko_dir.cli import parse_args_to_config
from himeko_dir.crypto import (
    answer_sign_input,
    b64_decode_exact,
    b64_encode,
    contact_accept_sign_input,
    contact_req_sign_input,
    generate_keypair,
    key_rotate_sign_input,
    offer_sign_input,
    register_sign_input,
    reject_sign_input,
    sign_ed25519,
    ws_auth_sign_input,
)
from himeko_dir.ratelimit import RateLimitConfig, RateLimitRule
from himeko_dir.server import DirectoryConfig, create_app


ORIGIN = "http://testserver"


class FakeClock:
    def __init__(self, now: float = 1733349000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def register_user(
    client: TestClient,
    username: str,
    priv: bytes,
    pub: bytes,
    origin: str = ORIGIN,
) -> dict[str, Any]:
    pub_b64 = b64_encode(pub)
    ch_resp = client.post(
        "/register/challenge",
        json={"username": username, "public_key": pub_b64},
    )
    assert ch_resp.status_code == 200, ch_resp.text
    nonce_b64 = ch_resp.json()["nonce"]
    nonce_raw = b64_decode_exact(nonce_b64, 32)
    norm_user = username.lower()
    sig = sign_ed25519(priv, register_sign_input(origin, norm_user, pub, nonce_raw))
    reg_resp = client.post(
        "/register",
        json={
            "username": username,
            "public_key": pub_b64,
            "nonce": nonce_b64,
            "signature": b64_encode(sig),
        },
    )
    assert reg_resp.status_code == 201, reg_resp.text
    return reg_resp.json()


def ws_authenticate(
    ws: Any,
    username: str,
    priv: bytes,
    pub: bytes,
    origin: str = ORIGIN,
) -> dict[str, Any]:
    challenge = ws.receive_json()
    assert challenge["type"] == "auth_challenge"
    nonce_raw = b64_decode_exact(challenge["nonce"], 32)
    sig = sign_ed25519(priv, ws_auth_sign_input(origin, username.lower(), pub, nonce_raw))
    ws.send_json(
        {
            "type": "auth_response",
            "username": username,
            "signature": b64_encode(sig),
        }
    )
    return ws.receive_json()


class DirectoryServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.cfg = DirectoryConfig(
            origin=ORIGIN,
            db_path=":memory:",
            enable_listing=True,
            rate_limits=RateLimitConfig(
                register_challenge_ip=RateLimitRule(100, 60.0),
                register_challenge_account=RateLimitRule(100, 60.0),
                register_ip=RateLimitRule(100, 60.0),
                register_account=RateLimitRule(100, 60.0),
                rotate_key_ip=RateLimitRule(100, 60.0),
                rotate_key_account=RateLimitRule(100, 60.0),
                contact_request_ip=RateLimitRule(100, 60.0),
                contact_request_account=RateLimitRule(100, 60.0),
                connect_offer_ip=RateLimitRule(100, 60.0),
                connect_offer_account=RateLimitRule(100, 60.0),
            ),
            clock=self.clock,
        )
        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)

    def test_registration_replay_expiry_and_privacy(self) -> None:
        priv_a, pub_a = generate_keypair()
        pub_a_b64 = b64_encode(pub_a)

        # Case-normalized registration.
        res = register_user(self.client, "Alice", priv_a, pub_a)
        self.assertEqual(res, {"username": "alice", "public_key": pub_a_b64})

        # Duplicate username fails on challenge and register.
        dup_ch = self.client.post(
            "/register/challenge",
            json={"username": "alice", "public_key": pub_a_b64},
        )
        self.assertEqual(dup_ch.status_code, 409)

        # Lookup omits online status even while connected to /ws.
        with self.client.websocket_connect("/ws") as ws_a:
            auth_ok = ws_authenticate(ws_a, "alice", priv_a, pub_a)
            self.assertEqual(auth_ok["type"], "auth_ok")
            lookup = self.client.get("/users/ALICE")
            self.assertEqual(lookup.status_code, 200)
            body = lookup.json()
            self.assertEqual(body, {"username": "alice", "public_key": pub_a_b64, "rotation": None})
            self.assertNotIn("online", body)

        # Listing returns usernames only.
        listing = self.client.get("/users")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json(), {"users": ["alice"]})

        # Challenge replay/reuse & expiry checks for bob.
        priv_b, pub_b = generate_keypair()
        pub_b_b64 = b64_encode(pub_b)
        ch = self.client.post(
            "/register/challenge",
            json={"username": "bob", "public_key": pub_b_b64},
        )
        self.assertEqual(ch.status_code, 200)
        nonce_b64 = ch.json()["nonce"]
        nonce_raw = b64_decode_exact(nonce_b64, 32)
        self.assertEqual(ch.json()["expires_at"], int(self.clock.now + 60))

        # Invalid signature -> 401 AND burns nonce.
        bad_sig = sign_ed25519(priv_a, register_sign_input(ORIGIN, "bob", pub_b, nonce_raw))
        bad_reg = self.client.post(
            "/register",
            json={
                "username": "bob",
                "public_key": pub_b_b64,
                "nonce": nonce_b64,
                "signature": b64_encode(bad_sig),
            },
        )
        self.assertEqual(bad_reg.status_code, 401)

        # Retrying with valid signature on burned nonce -> 400.
        good_sig = sign_ed25519(priv_b, register_sign_input(ORIGIN, "bob", pub_b, nonce_raw))
        reuse_reg = self.client.post(
            "/register",
            json={
                "username": "bob",
                "public_key": pub_b_b64,
                "nonce": nonce_b64,
                "signature": b64_encode(good_sig),
            },
        )
        self.assertEqual(reuse_reg.status_code, 400)

        # Expired challenge -> 400.
        ch2 = self.client.post(
            "/register/challenge",
            json={"username": "bob", "public_key": pub_b_b64},
        ).json()
        nonce2_raw = b64_decode_exact(ch2["nonce"], 32)
        self.clock.advance(60.0)
        sig2 = sign_ed25519(priv_b, register_sign_input(ORIGIN, "bob", pub_b, nonce2_raw))
        exp_reg = self.client.post(
            "/register",
            json={
                "username": "bob",
                "public_key": pub_b_b64,
                "nonce": ch2["nonce"],
                "signature": b64_encode(sig2),
            },
        )
        self.assertEqual(exp_reg.status_code, 400)

    def test_disable_listing_and_http_rate_limit(self) -> None:
        cfg = DirectoryConfig(
            origin=ORIGIN,
            db_path=":memory:",
            enable_listing=False,
            rate_limits=RateLimitConfig(
                register_challenge_ip=RateLimitRule(2, 60.0),
                register_challenge_account=RateLimitRule(5, 60.0),
            ),
            clock=self.clock,
        )
        with TestClient(create_app(cfg)) as c:
            self.assertEqual(c.get("/users").status_code, 403)
            _, pub = generate_keypair()
            pub_b64 = b64_encode(pub)
            self.assertEqual(
                c.post("/register/challenge", json={"username": "user1", "public_key": pub_b64}).status_code,
                200,
            )
            self.assertEqual(
                c.post("/register/challenge", json={"username": "user2", "public_key": pub_b64}).status_code,
                200,
            )
            limited = c.post("/register/challenge", json={"username": "user3", "public_key": pub_b64})
            self.assertEqual(limited.status_code, 429)
            self.assertIn("Retry-After", limited.headers)

            self.clock.advance(61.0)
            self.assertEqual(
                c.post("/register/challenge", json={"username": "user3", "public_key": pub_b64}).status_code,
                200,
            )

    def _make_mutual_contacts(
        self,
        alice: tuple[str, bytes, bytes],
        bob: tuple[str, bytes, bytes],
    ) -> None:
        name_a, priv_a, pub_a = alice
        name_b, priv_b, pub_b = bob
        with self.client.websocket_connect("/ws") as ws_a, self.client.websocket_connect("/ws") as ws_b:
            ws_authenticate(ws_a, name_a, priv_a, pub_a)
            ws_authenticate(ws_b, name_b, priv_b, pub_b)
            ts = int(self.clock.now)
            req_sig = sign_ed25519(
                priv_a, contact_req_sign_input(ORIGIN, "req-init", name_a, name_b, ts)
            )
            ws_a.send_json(
                {
                    "type": "contact_request",
                    "request_id": "req-init",
                    "to": name_b,
                    "timestamp": ts,
                    "signature": b64_encode(req_sig),
                }
            )
            fwd_req = ws_b.receive_json()
            self.assertEqual(fwd_req["type"], "contact_request")

            acc_sig = sign_ed25519(
                priv_b, contact_accept_sign_input(ORIGIN, "req-init", name_b, name_a, ts + 1)
            )
            ws_b.send_json(
                {
                    "type": "contact_accept",
                    "request_id": "req-init",
                    "to": name_a,
                    "timestamp": ts + 1,
                    "signature": b64_encode(acc_sig),
                }
            )
            self.assertEqual(ws_a.receive_json()["type"], "contact_accept")
            self.assertEqual(ws_a.receive_json(), {"type": "peer_online", "username": name_b})
            self.assertEqual(ws_b.receive_json(), {"type": "peer_online", "username": name_a})

    def test_offline_contact_request_accept_reject_ttl_and_caps(self) -> None:
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()
        priv_c, pub_c = generate_keypair()
        register_user(self.client, "alice", priv_a, pub_a)
        register_user(self.client, "bob", priv_b, pub_b)
        register_user(self.client, "carol", priv_c, pub_c)

        # Alice sends two contact requests while Bob is offline.
        with self.client.websocket_connect("/ws") as ws_a:
            ws_authenticate(ws_a, "alice", priv_a, pub_a)
            ts1 = int(self.clock.now)
            ws_a.send_json(
                {
                    "type": "contact_request",
                    "request_id": "req-1",
                    "to": "bob",
                    "timestamp": ts1,
                    "signature": b64_encode(
                        sign_ed25519(priv_a, contact_req_sign_input(ORIGIN, "req-1", "alice", "bob", ts1))
                    ),
                }
            )
            ws_a.send_json(
                {
                    "type": "contact_request",
                    "request_id": "req-2",
                    "to": "bob",
                    "timestamp": ts1 + 1,
                    "signature": b64_encode(
                        sign_ed25519(
                            priv_a, contact_req_sign_input(ORIGIN, "req-2", "alice", "bob", ts1 + 1)
                        )
                    ),
                }
            )

        # Bob logs in while Alice is offline -> sees both pending requests in auth_ok.
        with self.client.websocket_connect("/ws") as ws_b:
            auth_b = ws_authenticate(ws_b, "bob", priv_b, pub_b)
            self.assertEqual(auth_b["online_contacts"], [])
            self.assertEqual([r["request_id"] for r in auth_b["pending_contact_requests"]], ["req-1", "req-2"])

            # Bob rejects req-1 and accepts req-2 while Alice is offline.
            ws_b.send_json({"type": "contact_reject", "request_id": "req-1", "to": "alice"})
            ts_acc = int(self.clock.now)
            acc_sig = sign_ed25519(
                priv_b, contact_accept_sign_input(ORIGIN, "req-2", "bob", "alice", ts_acc)
            )
            ws_b.send_json(
                {
                    "type": "contact_accept",
                    "request_id": "req-2",
                    "to": "alice",
                    "timestamp": ts_acc,
                    "signature": b64_encode(acc_sig),
                }
            )
            # Re-check pending requests inside Bob's DB by checking req-1 cannot be rejected twice.
            ws_b.send_json({"type": "contact_reject", "request_id": "req-1", "to": "alice"})
            err = ws_b.receive_json()
            self.assertEqual(err["type"], "error")
            self.assertEqual(err["code"], "request_not_found")

        # Alice logs in -> receives auth_ok THEN queued contact_accept.
        with self.client.websocket_connect("/ws") as ws_a:
            auth_a = ws_authenticate(ws_a, "alice", priv_a, pub_a)
            self.assertEqual(auth_a["type"], "auth_ok")
            self.assertEqual(auth_a["online_contacts"], [])
            queued_acc = ws_a.receive_json()
            self.assertEqual(
                queued_acc,
                {
                    "type": "contact_accept",
                    "request_id": "req-2",
                    "from": "bob",
                    "public_key": b64_encode(pub_b),
                    "timestamp": ts_acc,
                    "signature": b64_encode(acc_sig),
                },
            )

        # Test 7-day TTL & queue caps in a dedicated app instance.
        cap_clock = FakeClock()
        cap_cfg = DirectoryConfig(
            origin=ORIGIN,
            db_path=":memory:",
            max_pending_requests_per_sender=2,
            max_pending_requests_per_recipient=2,
            clock=cap_clock,
        )
        with TestClient(create_app(cap_cfg)) as c:
            register_user(c, "alice", priv_a, pub_a)
            register_user(c, "bob", priv_b, pub_b)
            register_user(c, "carol", priv_c, pub_c)
            with c.websocket_connect("/ws") as ws_a:
                ws_authenticate(ws_a, "alice", priv_a, pub_a)
                for idx in range(1, 4):
                    ts = int(cap_clock.now) + idx
                    rid = f"r-{idx}"
                    ws_a.send_json(
                        {
                            "type": "contact_request",
                            "request_id": rid,
                            "to": "bob",
                            "timestamp": ts,
                            "signature": b64_encode(
                                sign_ed25519(
                                    priv_a, contact_req_sign_input(ORIGIN, rid, "alice", "bob", ts)
                                )
                            ),
                        }
                    )
                err = ws_a.receive_json()
                self.assertEqual(err["type"], "error")
                self.assertEqual(err["code"], "sender_queue_full")

            # Advance past 7-day TTL -> Bob sees 0 pending requests.
            cap_clock.advance(7 * 86400 + 1)
            with c.websocket_connect("/ws") as ws_b:
                auth_b = ws_authenticate(ws_b, "bob", priv_b, pub_b)
                self.assertEqual(auth_b["pending_contact_requests"], [])

        # Test recipient queue cap across multiple senders.
        rec_cfg = DirectoryConfig(
            origin=ORIGIN,
            db_path=":memory:",
            max_pending_requests_per_sender=10,
            max_pending_requests_per_recipient=1,
            clock=cap_clock,
        )
        with TestClient(create_app(rec_cfg)) as c:
            register_user(c, "alice", priv_a, pub_a)
            register_user(c, "bob", priv_b, pub_b)
            register_user(c, "carol", priv_c, pub_c)
            ts = int(cap_clock.now)
            with c.websocket_connect("/ws") as ws_a:
                ws_authenticate(ws_a, "alice", priv_a, pub_a)
                ws_a.send_json(
                    {
                        "type": "contact_request",
                        "request_id": "rec-1",
                        "to": "bob",
                        "timestamp": ts,
                        "signature": b64_encode(
                            sign_ed25519(
                                priv_a, contact_req_sign_input(ORIGIN, "rec-1", "alice", "bob", ts)
                            )
                        ),
                    }
                )
            with c.websocket_connect("/ws") as ws_c:
                ws_authenticate(ws_c, "carol", priv_c, pub_c)
                ws_c.send_json(
                    {
                        "type": "contact_request",
                        "request_id": "rec-2",
                        "to": "bob",
                        "timestamp": ts,
                        "signature": b64_encode(
                            sign_ed25519(
                                priv_c, contact_req_sign_input(ORIGIN, "rec-2", "carol", "bob", ts)
                            )
                        ),
                    }
                )
                err = ws_c.receive_json()
                self.assertEqual(err["code"], "recipient_queue_full")


    def test_session_supersede_and_invalid_signaling_sigs(self) -> None:
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()
        register_user(self.client, "alice", priv_a, pub_a)
        register_user(self.client, "bob", priv_b, pub_b)
        self._make_mutual_contacts(("alice", priv_a, pub_a), ("bob", priv_b, pub_b))

        with self.client.websocket_connect("/ws") as ws_b:
            ws_authenticate(ws_b, "bob", priv_b, pub_b)
            with self.client.websocket_connect("/ws") as ws_a1:
                ws_authenticate(ws_a1, "alice", priv_a, pub_a)
                self.assertEqual(ws_b.receive_json(), {"type": "peer_online", "username": "alice"})

                # Second session supersedes ws_a1 without causing Bob to see peer_offline.
                with self.client.websocket_connect("/ws") as ws_a2:
                    auth2 = ws_authenticate(ws_a2, "alice", priv_a, pub_a)
                    self.assertEqual(auth2["online_contacts"], ["bob"])
                    sup = ws_a1.receive_json()
                    self.assertEqual(sup["type"], "error")
                    self.assertEqual(sup["code"], "session_superseded")

                    # Invalid signatures on offer/answer/reject are rejected.
                    ts = int(self.clock.now)
                    bad_sig = b64_encode(b"\x00" * 64)
                    ws_a2.send_json(
                        {
                            "type": "connect_offer",
                            "session_id": "s-bad",
                            "to": "bob",
                            "timestamp": ts,
                            "ice_ufrag": "u",
                            "ice_pwd": "p" * 22,
                            "candidates": [],
                            "signature": bad_sig,
                        }
                    )
                    self.assertEqual(ws_a2.receive_json()["code"], "invalid_signature")

                    ws_a2.send_json(
                        {
                            "type": "connect_answer",
                            "session_id": "s-bad",
                            "to": "bob",
                            "timestamp": ts,
                            "ice_ufrag": "u",
                            "ice_pwd": "p" * 22,
                            "candidates": [],
                            "signature": bad_sig,
                        }
                    )
                    self.assertEqual(ws_a2.receive_json()["code"], "invalid_signature")

                    ws_a2.send_json(
                        {
                            "type": "connect_reject",
                            "session_id": "s-bad",
                            "to": "bob",
                            "timestamp": ts,
                            "reason": "busy",
                            "signature": bad_sig,
                        }
                    )
                    self.assertEqual(ws_a2.receive_json()["code"], "invalid_signature")

                # Now ws_a2 closed -> Bob receives exactly one peer_offline (not from ws_a1 close!).
                self.assertEqual(ws_b.receive_json(), {"type": "peer_offline", "username": "alice"})

    def test_presence_remove_block_and_ice_signaling(self) -> None:
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()
        priv_c, pub_c = generate_keypair()
        register_user(self.client, "alice", priv_a, pub_a)
        register_user(self.client, "bob", priv_b, pub_b)
        register_user(self.client, "carol", priv_c, pub_c)

        self._make_mutual_contacts(("alice", priv_a, pub_a), ("bob", priv_b, pub_b))

        # Stranger Carol does NOT see Alice or Bob and cannot send connect_offer.
        with (
            self.client.websocket_connect("/ws") as ws_a,
            self.client.websocket_connect("/ws") as ws_b,
            self.client.websocket_connect("/ws") as ws_c,
        ):
            auth_a = ws_authenticate(ws_a, "alice", priv_a, pub_a)
            self.assertEqual(auth_a["online_contacts"], [])
            auth_b = ws_authenticate(ws_b, "bob", priv_b, pub_b)
            self.assertEqual(auth_b["online_contacts"], ["alice"])
            self.assertEqual(ws_a.receive_json(), {"type": "peer_online", "username": "bob"})

            auth_c = ws_authenticate(ws_c, "carol", priv_c, pub_c)
            self.assertEqual(auth_c["online_contacts"], [])

            ts = int(self.clock.now)
            cands = [
                {
                    "kind": "host",
                    "ip": "2001:db8::1",
                    "port": 51234,
                    "priority": 2122260223,
                    "foundation": "1",
                }
            ]
            # Stranger connect_offer rejected.
            carol_sig = sign_ed25519(
                priv_c,
                offer_sign_input(ORIGIN, "s-stranger", "carol", "alice", ts, "u1", "p" * 22, cands),
            )
            ws_c.send_json(
                {
                    "type": "connect_offer",
                    "session_id": "s-stranger",
                    "to": "alice",
                    "timestamp": ts,
                    "ice_ufrag": "u1",
                    "ice_pwd": "p" * 22,
                    "candidates": cands,
                    "signature": b64_encode(carol_sig),
                }
            )
            self.assertEqual(ws_c.receive_json()["code"], "not_contacts")

            # Valid offer Alice -> Bob -> Answer Bob -> Alice.
            offer_sig = sign_ed25519(
                priv_a,
                offer_sign_input(ORIGIN, "sess-1", "alice", "bob", ts, "ufragA", "pwdA" * 6, cands),
            )
            ws_a.send_json(
                {
                    "type": "connect_offer",
                    "session_id": "sess-1",
                    "to": "bob",
                    "timestamp": ts,
                    "ice_ufrag": "ufragA",
                    "ice_pwd": "pwdA" * 6,
                    "candidates": cands,
                    "signature": b64_encode(offer_sig),
                }
            )
            fwd_offer = ws_b.receive_json()
            self.assertEqual(fwd_offer["type"], "connect_offer")
            self.assertEqual(fwd_offer["from"], "alice")
            self.assertEqual(fwd_offer["to"], "bob")
            self.assertEqual(fwd_offer["candidates"], cands)

            ans_sig = sign_ed25519(
                priv_b,
                answer_sign_input(ORIGIN, "sess-1", "bob", "alice", ts + 1, "ufragB", "pwdB" * 6, cands),
            )
            ws_b.send_json(
                {
                    "type": "connect_answer",
                    "session_id": "sess-1",
                    "to": "alice",
                    "timestamp": ts + 1,
                    "ice_ufrag": "ufragB",
                    "ice_pwd": "pwdB" * 6,
                    "candidates": cands,
                    "signature": b64_encode(ans_sig),
                }
            )
            fwd_ans = ws_a.receive_json()
            self.assertEqual(fwd_ans["type"], "connect_answer")
            self.assertEqual(fwd_ans["from"], "bob")

            # Valid connect_reject Bob -> Alice.
            rej_sig = sign_ed25519(
                priv_b, reject_sign_input(ORIGIN, "sess-2", "bob", "alice", ts + 2, "busy")
            )
            ws_b.send_json(
                {
                    "type": "connect_reject",
                    "session_id": "sess-2",
                    "to": "alice",
                    "timestamp": ts + 2,
                    "reason": "busy",
                    "signature": b64_encode(rej_sig),
                }
            )
            fwd_rej = ws_a.receive_json()
            self.assertEqual(fwd_rej["type"], "connect_reject")
            self.assertEqual(fwd_rej["from"], "bob")
            self.assertEqual(fwd_rej["reason"], "busy")

            # contact_remove revokes presence and blocks future signaling.
            ws_a.send_json({"type": "contact_remove", "username": "bob"})
            self.assertEqual(ws_b.receive_json(), {"type": "peer_offline", "username": "alice"})
            self.assertEqual(ws_a.receive_json(), {"type": "peer_offline", "username": "bob"})

            # Bob cannot send contact_request or connect_offer to Alice now.
            ws_b.send_json(
                {
                    "type": "contact_request",
                    "request_id": "req-blocked",
                    "to": "alice",
                    "timestamp": ts + 3,
                    "signature": b64_encode(
                        sign_ed25519(
                            priv_b,
                            contact_req_sign_input(ORIGIN, "req-blocked", "bob", "alice", ts + 3),
                        )
                    ),
                }
            )
            self.assertEqual(ws_b.receive_json()["code"], "blocked")

        # Offer to offline contact returns peer_offline with session_id & to.
        self._make_mutual_contacts(("alice", priv_a, pub_a), ("carol", priv_c, pub_c))
        with self.client.websocket_connect("/ws") as ws_a:
            ws_authenticate(ws_a, "alice", priv_a, pub_a)
            ts = int(self.clock.now)
            sig = sign_ed25519(
                priv_a, offer_sign_input(ORIGIN, "sess-off", "alice", "carol", ts, "u", "p" * 22, [])
            )
            ws_a.send_json(
                {
                    "type": "connect_offer",
                    "session_id": "sess-off",
                    "to": "carol",
                    "timestamp": ts,
                    "ice_ufrag": "u",
                    "ice_pwd": "p" * 22,
                    "candidates": [],
                    "signature": b64_encode(sig),
                }
            )
            self.assertEqual(
                ws_a.receive_json(),
                {"type": "peer_offline", "session_id": "sess-off", "to": "carol"},
            )

    def test_key_rotation_and_ws_push(self) -> None:
        priv_a1, pub_a1 = generate_keypair()
        priv_a2, pub_a2 = generate_keypair()
        priv_a3, pub_a3 = generate_keypair()
        priv_b, pub_b = generate_keypair()

        register_user(self.client, "alice", priv_a1, pub_a1)
        register_user(self.client, "bob", priv_b, pub_b)
        self._make_mutual_contacts(("alice", priv_a1, pub_a1), ("bob", priv_b, pub_b))

        with self.client.websocket_connect("/ws") as ws_b:
            ws_authenticate(ws_b, "bob", priv_b, pub_b)

            ts1 = 1733349500
            rot_msg1 = key_rotate_sign_input(ORIGIN, "alice", pub_a1, pub_a2, ts1)
            sig_old1 = sign_ed25519(priv_a1, rot_msg1)
            sig_new1 = sign_ed25519(priv_a2, rot_msg1)

            # Bad sig_new rejected with 401.
            bad_rot = self.client.post(
                "/rotate-key",
                json={
                    "username": "alice",
                    "new_public_key": b64_encode(pub_a2),
                    "timestamp": ts1,
                    "sig_old": b64_encode(sig_old1),
                    "sig_new": b64_encode(sig_old1),
                },
            )
            self.assertEqual(bad_rot.status_code, 401)

            # Valid rotation succeeds and notifies online contact Bob.
            ok_rot = self.client.post(
                "/rotate-key",
                json={
                    "username": "alice",
                    "new_public_key": b64_encode(pub_a2),
                    "timestamp": ts1,
                    "sig_old": b64_encode(sig_old1),
                    "sig_new": b64_encode(sig_new1),
                },
            )
            self.assertEqual(ok_rot.status_code, 200)
            self.assertEqual(ok_rot.json()["public_key"], b64_encode(pub_a2))

            pushed = ws_b.receive_json()
            self.assertEqual(
                pushed,
                {
                    "type": "peer_key_rotated",
                    "username": "alice",
                    "old_public_key": b64_encode(pub_a1),
                    "new_public_key": b64_encode(pub_a2),
                    "timestamp": ts1,
                    "sig_old": b64_encode(sig_old1),
                    "sig_new": b64_encode(sig_new1),
                },
            )

            # Non-newer timestamp rejected with 400.
            rot_msg_stale = key_rotate_sign_input(ORIGIN, "alice", pub_a2, pub_a3, ts1)
            stale_rot = self.client.post(
                "/rotate-key",
                json={
                    "username": "alice",
                    "new_public_key": b64_encode(pub_a3),
                    "timestamp": ts1,
                    "sig_old": b64_encode(sign_ed25519(priv_a2, rot_msg_stale)),
                    "sig_new": b64_encode(sign_ed25519(priv_a3, rot_msg_stale)),
                },
            )
            self.assertEqual(stale_rot.status_code, 400)

        # GET /users/alice reflects new key and latest rotation.
        lookup = self.client.get("/users/alice").json()
        self.assertEqual(lookup["public_key"], b64_encode(pub_a2))
        self.assertEqual(lookup["rotation"]["timestamp"], ts1)

        # WS auth rejects old key and accepts new key.
        with self.client.websocket_connect("/ws") as ws_old:
            err = ws_authenticate(ws_old, "alice", priv_a1, pub_a1)
            self.assertEqual(err["type"], "error")
            self.assertEqual(err["code"], "invalid_signature")

        with self.client.websocket_connect("/ws") as ws_new:
            ok = ws_authenticate(ws_new, "alice", priv_a2, pub_a2)
            self.assertEqual(ok["type"], "auth_ok")

    def test_ws_auth_failures_and_ws_rate_limits(self) -> None:
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()
        register_user(self.client, "alice", priv_a, pub_a)
        register_user(self.client, "bob", priv_b, pub_b)

        # Unknown user fails WS auth.
        with self.client.websocket_connect("/ws") as ws:
            res = ws_authenticate(ws, "nobody", priv_a, pub_a)
            self.assertEqual(res["type"], "error")
            self.assertEqual(res["code"], "unknown_user")

        # Expired WS auth challenge fails.
        with self.client.websocket_connect("/ws") as ws:
            ch = ws.receive_json()
            nonce = b64_decode_exact(ch["nonce"], 32)
            self.clock.advance(31.0)
            sig = sign_ed25519(priv_a, ws_auth_sign_input(ORIGIN, "alice", pub_a, nonce))
            ws.send_json({"type": "auth_response", "username": "alice", "signature": b64_encode(sig)})
            res = ws.receive_json()
            self.assertEqual(res["type"], "error")
            self.assertEqual(res["code"], "challenge_expired")

        # WS connect_offer rate limit.
        rl_cfg = DirectoryConfig(
            origin=ORIGIN,
            db_path=":memory:",
            rate_limits=RateLimitConfig(
                connect_offer_ip=RateLimitRule(1, 60.0),
                connect_offer_account=RateLimitRule(1, 60.0),
            ),
            clock=self.clock,
        )
        with TestClient(create_app(rl_cfg)) as c:
            register_user(c, "alice", priv_a, pub_a)
            register_user(c, "bob", priv_b, pub_b)
            with c.websocket_connect("/ws") as ws_a, c.websocket_connect("/ws") as ws_b:
                ws_authenticate(ws_a, "alice", priv_a, pub_a)
                ws_authenticate(ws_b, "bob", priv_b, pub_b)
                ts = int(self.clock.now)
                ws_a.send_json(
                    {
                        "type": "contact_request",
                        "request_id": "r-rl",
                        "to": "bob",
                        "timestamp": ts,
                        "signature": b64_encode(
                            sign_ed25519(
                                priv_a, contact_req_sign_input(ORIGIN, "r-rl", "alice", "bob", ts)
                            )
                        ),
                    }
                )
                self.assertEqual(ws_b.receive_json()["type"], "contact_request")
                ws_b.send_json(
                    {
                        "type": "contact_accept",
                        "request_id": "r-rl",
                        "to": "alice",
                        "timestamp": ts,
                        "signature": b64_encode(
                            sign_ed25519(
                                priv_b, contact_accept_sign_input(ORIGIN, "r-rl", "bob", "alice", ts)
                            )
                        ),
                    }
                )
                self.assertEqual(ws_a.receive_json()["type"], "contact_accept")
                self.assertEqual(ws_a.receive_json()["type"], "peer_online")
                self.assertEqual(ws_b.receive_json()["type"], "peer_online")

                sig1 = sign_ed25519(
                    priv_a, offer_sign_input(ORIGIN, "s1", "alice", "bob", ts, "u", "p" * 22, [])
                )
                ws_a.send_json(
                    {
                        "type": "connect_offer",
                        "session_id": "s1",
                        "to": "bob",
                        "timestamp": ts,
                        "ice_ufrag": "u",
                        "ice_pwd": "p" * 22,
                        "candidates": [],
                        "signature": b64_encode(sig1),
                    }
                )
                self.assertEqual(ws_b.receive_json()["type"], "connect_offer")

                sig2 = sign_ed25519(
                    priv_a, offer_sign_input(ORIGIN, "s2", "alice", "bob", ts, "u", "p" * 22, [])
                )
                ws_a.send_json(
                    {
                        "type": "connect_offer",
                        "session_id": "s2",
                        "to": "bob",
                        "timestamp": ts,
                        "ice_ufrag": "u",
                        "ice_pwd": "p" * 22,
                        "candidates": [],
                        "signature": b64_encode(sig2),
                    }
                )
                err = ws_a.receive_json()
                self.assertEqual(err["type"], "error")
                self.assertEqual(err["code"], "rate_limited")

    def test_file_sqlite_persistence_across_restart(self) -> None:
        priv_a, pub_a = generate_keypair()
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "dir.db"
            app1 = create_app(DirectoryConfig(origin=ORIGIN, db_path=db_file, clock=self.clock))
            with TestClient(app1) as c1:
                register_user(c1, "alice", priv_a, pub_a)

            app2 = create_app(DirectoryConfig(origin=ORIGIN, db_path=db_file, clock=self.clock))
            with TestClient(app2) as c2:
                resp = c2.get("/users/alice")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.json()["public_key"], b64_encode(pub_a))


class CLITests(unittest.TestCase):
    def test_cli_flags(self) -> None:
        args, cfg = parse_args_to_config(
            [
                "--host",
                "0.0.0.0",
                "--port",
                "8443",
                "--origin",
                "https://Dir.Example.com:443/",
                "--db",
                "/tmp/himeko.db",
                "--tls-cert",
                "/tmp/cert.pem",
                "--tls-key",
                "/tmp/key.pem",
                "--disable-listing",
            ]
        )
        self.assertEqual(args.host, "0.0.0.0")
        self.assertEqual(args.port, 8443)
        self.assertEqual(cfg.origin, "https://dir.example.com")
        self.assertEqual(str(cfg.db_path), "/tmp/himeko.db")
        self.assertFalse(cfg.enable_listing)
        self.assertEqual(args.tls_cert, "/tmp/cert.pem")
        self.assertEqual(args.tls_key, "/tmp/key.pem")


if __name__ == "__main__":
    unittest.main()
