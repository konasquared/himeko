"""FastAPI directory server application factory and HTTP/WebSocket handlers."""

from __future__ import annotations

import asyncio
import json
import math
import os
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from pydantic import BaseModel, StrictInt, StrictStr

from .crypto import (
    answer_sign_input,
    b64_decode_exact,
    b64_encode,
    contact_accept_sign_input,
    contact_req_sign_input,
    key_rotate_sign_input,
    normalize_origin,
    normalize_username,
    offer_sign_input,
    register_sign_input,
    reject_sign_input,
    verify_ed25519,
    ws_auth_sign_input,
)
from .ratelimit import RateLimitConfig, RateLimitRule, SlidingWindowLimiter
from .storage import (
    AuthError,
    BlockedError,
    ChallengeError,
    ConflictError,
    DirectoryStorage,
    NotFoundError,
    QueueFullError,
    RotationRecord,
    StorageError,
    ValidationError,
)


@dataclass
class DirectoryConfig:
    """Configuration for the Himeko directory server."""

    origin: str = "http://127.0.0.1:8000"
    db_path: str | Path = "himeko_dir.db"
    enable_listing: bool = True
    register_challenge_ttl: int = 60
    ws_auth_challenge_ttl: int = 30
    pending_request_ttl: int = 7 * 86400
    max_pending_requests_per_recipient: int = 100
    max_pending_requests_per_sender: int = 50
    rate_limits: RateLimitConfig = field(default_factory=RateLimitConfig)
    clock: Callable[[], float] = time.time

    def __post_init__(self) -> None:
        self.origin = normalize_origin(self.origin)


class RegisterChallengeRequest(BaseModel):
    username: StrictStr
    public_key: StrictStr


class RegisterRequest(BaseModel):
    username: StrictStr
    public_key: StrictStr
    nonce: StrictStr
    signature: StrictStr


class RotateKeyRequest(BaseModel):
    username: StrictStr
    new_public_key: StrictStr
    timestamp: StrictInt
    sig_old: StrictStr
    sig_new: StrictStr


def _rotation_to_dict(rotation: RotationRecord | None) -> dict[str, Any] | None:
    if rotation is None:
        return None
    return {
        "old_public_key": b64_encode(rotation.old_public_key),
        "new_public_key": b64_encode(rotation.new_public_key),
        "timestamp": rotation.timestamp,
        "sig_old": b64_encode(rotation.sig_old),
        "sig_new": b64_encode(rotation.sig_new),
    }


def _client_ip(conn: Request | WebSocket) -> str:
    if conn.client is not None and conn.client.host:
        return conn.client.host
    return "unknown"


def _is_uint64(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val < (1 << 64)


def _validate_candidates(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise ValueError("candidates must be a list")
    validated: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("each candidate must be an object")
        kind = item.get("kind")
        ip = item.get("ip")
        port = item.get("port")
        priority = item.get("priority")
        foundation = item.get("foundation")
        if not isinstance(kind, str) or not isinstance(ip, str) or not isinstance(foundation, str):
            raise ValueError("candidate kind, ip, and foundation must be strings")
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("candidate port must be an integer in [0, 65535]")
        if (
            isinstance(priority, bool)
            or not isinstance(priority, int)
            or not (0 <= priority <= 0xFFFFFFFF)
        ):
            raise ValueError("candidate priority must be an integer in [0, 2^32)")
        validated.append(
            {
                "kind": kind,
                "ip": ip,
                "port": port,
                "priority": priority,
                "foundation": foundation,
            }
        )
    return validated


class _PresenceHub:
    """Tracks active authenticated WebSocket connections per username."""

    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}

    def is_online(self, username: str) -> bool:
        return username in self._connections

    def online_from(self, usernames: list[str]) -> list[str]:
        return [u for u in usernames if u in self._connections]

    async def register(self, username: str, ws: WebSocket) -> tuple[bool, WebSocket | None]:
        """Register active connection; returns (was_already_online, superseded_ws)."""
        prev = self._connections.get(username)
        self._connections[username] = ws
        return (prev is not None), prev

    def unregister_if_current(self, username: str, ws: WebSocket) -> bool:
        if self._connections.get(username) is ws:
            del self._connections[username]
            return True
        return False

    async def send_json(self, username: str, payload: dict[str, Any]) -> bool:
        ws = self._connections.get(username)
        if ws is None:
            return False
        try:
            await ws.send_json(payload)
            return True
        except Exception:
            return False

    async def broadcast_json(self, usernames: list[str], payload: dict[str, Any]) -> None:
        for user in usernames:
            await self.send_json(user, payload)


def _enforce_http_rate_limit(
    limiter: SlidingWindowLimiter,
    bucket: str,
    key: str,
    rule: RateLimitRule,
) -> None:
    allowed, retry_after = limiter.check(bucket, key, rule)
    if not allowed:
        headers = {"Retry-After": str(max(1, math.ceil(retry_after)))}
        raise HTTPException(status_code=429, detail="rate limit exceeded", headers=headers)


def _enforce_ws_rate_limit(
    limiter: SlidingWindowLimiter,
    bucket_prefix: str,
    ip: str,
    username: str,
    ip_rule: RateLimitRule,
    account_rule: RateLimitRule,
) -> bool:
    ok_ip, _ = limiter.check(f"{bucket_prefix}_ip", ip, ip_rule)
    if not ok_ip:
        return False
    ok_acct, _ = limiter.check(f"{bucket_prefix}_acct", username, account_rule)
    return ok_acct


def create_app(config: DirectoryConfig | None = None) -> FastAPI:
    """Create and configure the Himeko directory FastAPI application."""
    cfg = config or DirectoryConfig()
    storage = DirectoryStorage(
        cfg.db_path,
        pending_request_ttl=cfg.pending_request_ttl,
        max_pending_requests_per_recipient=cfg.max_pending_requests_per_recipient,
        max_pending_requests_per_sender=cfg.max_pending_requests_per_sender,
        clock=cfg.clock,
    )
    limiter = SlidingWindowLimiter(clock=cfg.clock)
    hub = _PresenceHub()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            storage.close()

    app = FastAPI(
        title="Himeko Directory Server",
        version="0.1.0",
        lifespan=lifespan,
        telemetry={
            "tracing": False,
            "metrics": False,
            "logs": False,
            "operation_spans": False,
        },
    )
    app.state.config = cfg
    app.state.storage = storage
    app.state.limiter = limiter
    app.state.hub = hub

    @app.post("/register/challenge")
    def post_register_challenge(body: RegisterChallengeRequest, request: Request) -> dict[str, Any]:
        ip = _client_ip(request)
        _enforce_http_rate_limit(
            limiter, "reg_challenge_ip", ip, cfg.rate_limits.register_challenge_ip
        )
        try:
            username = normalize_username(body.username)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _enforce_http_rate_limit(
            limiter, "reg_challenge_acct", username, cfg.rate_limits.register_challenge_account
        )
        try:
            raw_pubkey = b64_decode_exact(body.public_key, 32, "public_key")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        nonce = os.urandom(32)
        try:
            expires_at = storage.create_register_challenge(
                username=username,
                public_key=raw_pubkey,
                nonce=nonce,
                ttl_seconds=cfg.register_challenge_ttl,
            )
        except ConflictError as exc:
            raise HTTPException(status_code=409, detail=exc.message) from exc

        return {"nonce": b64_encode(nonce), "expires_at": expires_at}

    @app.post("/register", status_code=201)
    def post_register(body: RegisterRequest, request: Request) -> JSONResponse:
        ip = _client_ip(request)
        _enforce_http_rate_limit(limiter, "reg_ip", ip, cfg.rate_limits.register_ip)
        try:
            username = normalize_username(body.username)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _enforce_http_rate_limit(limiter, "reg_acct", username, cfg.rate_limits.register_account)
        try:
            raw_pubkey = b64_decode_exact(body.public_key, 32, "public_key")
            raw_nonce = b64_decode_exact(body.nonce, 32, "nonce")
            raw_sig = b64_decode_exact(body.signature, 64, "signature")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        sign_msg = register_sign_input(cfg.origin, username, raw_pubkey, raw_nonce)
        try:
            user = storage.consume_register_challenge_and_create_user(
                username=username,
                public_key=raw_pubkey,
                nonce=raw_nonce,
                verify_signature=lambda: verify_ed25519(raw_pubkey, sign_msg, raw_sig),
            )
        except ChallengeError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        except ConflictError as exc:
            raise HTTPException(status_code=409, detail=exc.message) from exc
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=exc.message) from exc

        return JSONResponse(
            status_code=201,
            content={"username": user.username, "public_key": b64_encode(user.public_key)},
        )

    @app.get("/users")
    def get_users() -> dict[str, list[str]]:
        if not cfg.enable_listing:
            raise HTTPException(status_code=403, detail="user listing is disabled")
        return {"users": storage.list_usernames()}

    @app.get("/users/{username}")
    def get_user(username: str) -> dict[str, Any]:
        try:
            norm = normalize_username(username)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        user = storage.get_user(norm)
        if user is None:
            raise HTTPException(status_code=404, detail="user not found")
        return {
            "username": user.username,
            "public_key": b64_encode(user.public_key),
            "rotation": _rotation_to_dict(user.rotation),
        }

    @app.post("/rotate-key")
    async def post_rotate_key(body: RotateKeyRequest, request: Request) -> dict[str, Any]:
        ip = _client_ip(request)
        _enforce_http_rate_limit(limiter, "rotate_ip", ip, cfg.rate_limits.rotate_key_ip)
        try:
            username = normalize_username(body.username)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _enforce_http_rate_limit(limiter, "rotate_acct", username, cfg.rate_limits.rotate_key_account)

        if not _is_uint64(body.timestamp):
            raise HTTPException(status_code=400, detail="timestamp must be uint64")
        try:
            new_pubkey = b64_decode_exact(body.new_public_key, 32, "new_public_key")
            sig_old = b64_decode_exact(body.sig_old, 64, "sig_old")
            sig_new = b64_decode_exact(body.sig_new, 64, "sig_new")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        def _verify_dual(old_pk: bytes, new_pk: bytes) -> bool:
            rot_msg = key_rotate_sign_input(cfg.origin, username, old_pk, new_pk, body.timestamp)
            return verify_ed25519(old_pk, rot_msg, sig_old) and verify_ed25519(
                new_pk, rot_msg, sig_new
            )

        try:
            updated_user, contacts = storage.rotate_key(
                username=username,
                new_public_key=new_pubkey,
                timestamp=body.timestamp,
                sig_old=sig_old,
                sig_new=sig_new,
                verify_signatures=_verify_dual,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=exc.message) from exc

        rot_dict = _rotation_to_dict(updated_user.rotation)
        assert rot_dict is not None
        event = {
            "type": "peer_key_rotated",
            "username": updated_user.username,
            **rot_dict,
        }
        await hub.broadcast_json(hub.online_from(contacts), event)

        return {
            "username": updated_user.username,
            "public_key": b64_encode(updated_user.public_key),
            "rotation": rot_dict,
        }

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket) -> None:
        await websocket.accept()
        ip = _client_ip(websocket)
        nonce = os.urandom(32)
        storage.create_ws_auth_challenge(nonce, ttl_seconds=cfg.ws_auth_challenge_ttl)
        await websocket.send_json({"type": "auth_challenge", "nonce": b64_encode(nonce)})

        # Phase 1: Authentication handshake
        try:
            raw_auth = await asyncio.wait_for(
                websocket.receive_text(),
                timeout=cfg.ws_auth_challenge_ttl,
            )
            auth_msg = json.loads(raw_auth)
        except asyncio.TimeoutError:
            await _ws_send_error(websocket, "auth_timeout", "authentication timed out")
            await websocket.close(code=4001)
            return
        except WebSocketDisconnect:
            return
        except Exception:
            await _ws_send_error(websocket, "invalid_message", "invalid JSON auth_response")
            await websocket.close(code=4002)
            return

        if not isinstance(auth_msg, dict) or auth_msg.get("type") != "auth_response":
            await _ws_send_error(websocket, "auth_required", "expected auth_response")
            await websocket.close(code=4002)
            return

        raw_user = auth_msg.get("username")
        raw_sig_b64 = auth_msg.get("signature")
        try:
            if not isinstance(raw_user, str) or not isinstance(raw_sig_b64, str):
                raise ValueError("username and signature must be strings")
            username = normalize_username(raw_user)
            sig_bytes = b64_decode_exact(raw_sig_b64, 64, "signature")
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_auth", str(exc))
            await websocket.close(code=4002)
            return

        try:
            storage.consume_ws_auth_challenge(
                nonce=nonce,
                username=username,
                verify_signature=lambda pk: verify_ed25519(
                    pk, ws_auth_sign_input(cfg.origin, username, pk, nonce), sig_bytes
                ),
            )
        except StorageError as exc:
            await _ws_send_error(websocket, exc.code, exc.message)
            await websocket.close(code=4003)
            return

        was_online, superseded_ws = await hub.register(username, websocket)
        if superseded_ws is not None:
            try:
                await superseded_ws.send_json(
                    {
                        "type": "error",
                        "code": "session_superseded",
                        "message": "connected from another session",
                    }
                )
                await superseded_ws.close(code=4000)
            except Exception:
                pass

        try:
            contacts = storage.get_contacts(username)
            online_contacts = hub.online_from(contacts)
            pending_reqs = [
                {
                    "request_id": req.request_id,
                    "from": req.from_user,
                    "public_key": b64_encode(req.public_key),
                    "timestamp": req.timestamp,
                    "signature": b64_encode(req.signature),
                }
                for req in storage.get_pending_contact_requests_for(username)
            ]

            await websocket.send_json(
                {
                    "type": "auth_ok",
                    "online_contacts": online_contacts,
                    "pending_contact_requests": pending_reqs,
                }
            )

            # Flush queued contact_accept notifications after auth_ok.
            for acc in storage.pop_pending_contact_accepts_for(username):
                await websocket.send_json(
                    {
                        "type": "contact_accept",
                        "request_id": acc.request_id,
                        "from": acc.from_user,
                        "public_key": b64_encode(acc.public_key),
                        "timestamp": acc.timestamp,
                        "signature": b64_encode(acc.signature),
                    }
                )

            if not was_online:
                await hub.broadcast_json(
                    online_contacts,
                    {"type": "peer_online", "username": username},
                )

            # Phase 2: Authenticated signaling loop
            while True:
                raw_text = await websocket.receive_text()
                try:
                    msg = json.loads(raw_text)
                except json.JSONDecodeError:
                    await _ws_send_error(websocket, "invalid_json", "message must be valid JSON")
                    continue

                if not isinstance(msg, dict) or not isinstance(msg.get("type"), str):
                    await _ws_send_error(
                        websocket, "invalid_message", "message must be an object with string type"
                    )
                    continue

                msg_type = msg["type"]
                await _handle_ws_message(
                    websocket=websocket,
                    username=username,
                    ip=ip,
                    msg_type=msg_type,
                    msg=msg,
                    cfg=cfg,
                    storage=storage,
                    limiter=limiter,
                    hub=hub,
                )
        except WebSocketDisconnect:
            pass
        finally:
            removed = hub.unregister_if_current(username, websocket)
            if removed:
                contacts_on_exit = storage.get_contacts(username)
                await hub.broadcast_json(
                    hub.online_from(contacts_on_exit),
                    {"type": "peer_offline", "username": username},
                )

    return app


async def _ws_send_error(websocket: WebSocket, code: str, message: str) -> None:
    try:
        await websocket.send_json({"type": "error", "code": code, "message": message})
    except Exception:
        pass


async def _handle_ws_message(
    *,
    websocket: WebSocket,
    username: str,
    ip: str,
    msg_type: str,
    msg: dict[str, Any],
    cfg: DirectoryConfig,
    storage: DirectoryStorage,
    limiter: SlidingWindowLimiter,
    hub: _PresenceHub,
) -> None:
    if msg_type == "contact_request":
        if not _enforce_ws_rate_limit(
            limiter,
            "ws_contact_req",
            ip,
            username,
            cfg.rate_limits.contact_request_ip,
            cfg.rate_limits.contact_request_account,
        ):
            await _ws_send_error(websocket, "rate_limited", "contact request rate limit exceeded")
            return

        request_id = msg.get("request_id")
        to_raw = msg.get("to")
        timestamp = msg.get("timestamp")
        sig_b64 = msg.get("signature")
        try:
            if not isinstance(request_id, str) or not (1 <= len(request_id) <= 128):
                raise ValueError("request_id must be a non-empty string")
            if not isinstance(to_raw, str):
                raise ValueError("to must be a string")
            to_user = normalize_username(to_raw)
            if to_user == username:
                raise ValueError("cannot send contact request to self")
            if not _is_uint64(timestamp):
                raise ValueError("timestamp must be uint64")
            if not isinstance(sig_b64, str):
                raise ValueError("signature must be a string")
            sig_bytes = b64_decode_exact(sig_b64, 64, "signature")
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_request", str(exc))
            return

        sender = storage.get_user(username)
        if sender is None:
            await _ws_send_error(websocket, "unknown_user", "sender not found")
            return
        sign_msg = contact_req_sign_input(cfg.origin, request_id, username, to_user, timestamp)
        if not verify_ed25519(sender.public_key, sign_msg, sig_bytes):
            await _ws_send_error(websocket, "invalid_signature", "contact_request signature invalid")
            return

        try:
            storage.add_pending_contact_request(
                request_id=request_id,
                from_user=username,
                to_user=to_user,
                public_key=sender.public_key,
                timestamp=timestamp,
                signature=sig_bytes,
            )
        except (NotFoundError, BlockedError, ConflictError, QueueFullError) as exc:
            await _ws_send_error(websocket, exc.code, exc.message)
            return

        await hub.send_json(
            to_user,
            {
                "type": "contact_request",
                "request_id": request_id,
                "from": username,
                "public_key": b64_encode(sender.public_key),
                "timestamp": timestamp,
                "signature": sig_b64,
            },
        )
        return

    if msg_type == "contact_accept":
        request_id = msg.get("request_id")
        to_raw = msg.get("to")
        timestamp = msg.get("timestamp")
        sig_b64 = msg.get("signature")
        try:
            if not isinstance(request_id, str) or not (1 <= len(request_id) <= 128):
                raise ValueError("request_id must be a non-empty string")
            if not isinstance(to_raw, str):
                raise ValueError("to must be a string")
            to_user = normalize_username(to_raw)
            if to_user == username:
                raise ValueError("cannot accept contact request from self")
            if not _is_uint64(timestamp):
                raise ValueError("timestamp must be uint64")
            if not isinstance(sig_b64, str):
                raise ValueError("signature must be a string")
            sig_bytes = b64_decode_exact(sig_b64, 64, "signature")
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_request", str(exc))
            return

        accepter = storage.get_user(username)
        if accepter is None:
            await _ws_send_error(websocket, "unknown_user", "accepter not found")
            return
        sign_msg = contact_accept_sign_input(cfg.origin, request_id, username, to_user, timestamp)
        if not verify_ed25519(accepter.public_key, sign_msg, sig_bytes):
            await _ws_send_error(websocket, "invalid_signature", "contact_accept signature invalid")
            return

        try:
            storage.accept_contact_request(
                request_id=request_id,
                accepter=username,
                requester=to_user,
            )
        except (NotFoundError, BlockedError) as exc:
            await _ws_send_error(websocket, exc.code, exc.message)
            return

        outbound = {
            "type": "contact_accept",
            "request_id": request_id,
            "from": username,
            "public_key": b64_encode(accepter.public_key),
            "timestamp": timestamp,
            "signature": sig_b64,
        }
        delivered = await hub.send_json(to_user, outbound)
        if delivered:
            await hub.send_json(to_user, {"type": "peer_online", "username": username})
            await hub.send_json(username, {"type": "peer_online", "username": to_user})
        else:
            storage.queue_pending_contact_accept(
                request_id=request_id,
                from_user=username,
                to_user=to_user,
                public_key=accepter.public_key,
                timestamp=timestamp,
                signature=sig_bytes,
            )
        return

    if msg_type == "contact_reject":
        request_id = msg.get("request_id")
        to_raw = msg.get("to")
        try:
            if not isinstance(request_id, str) or not (1 <= len(request_id) <= 128):
                raise ValueError("request_id must be a non-empty string")
            if not isinstance(to_raw, str):
                raise ValueError("to must be a string")
            to_user = normalize_username(to_raw)
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_request", str(exc))
            return

        try:
            storage.reject_contact_request(
                request_id=request_id,
                rejecter=username,
                requester=to_user,
            )
        except NotFoundError as exc:
            await _ws_send_error(websocket, exc.code, exc.message)
        return

    if msg_type == "contact_remove":
        target_raw = msg.get("username")
        try:
            if not isinstance(target_raw, str):
                raise ValueError("username must be a string")
            target = normalize_username(target_raw)
            if target == username:
                raise ValueError("cannot remove self")
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_request", str(exc))
            return

        try:
            was_contact = storage.remove_and_block_contact(username, target)
        except NotFoundError as exc:
            await _ws_send_error(websocket, exc.code, exc.message)
            return

        if was_contact and hub.is_online(target):
            await hub.send_json(target, {"type": "peer_offline", "username": username})
            await hub.send_json(username, {"type": "peer_offline", "username": target})
        return

    if msg_type in ("connect_offer", "connect_answer"):
        if msg_type == "connect_offer" and not _enforce_ws_rate_limit(
            limiter,
            "ws_connect_offer",
            ip,
            username,
            cfg.rate_limits.connect_offer_ip,
            cfg.rate_limits.connect_offer_account,
        ):
            await _ws_send_error(websocket, "rate_limited", "connect_offer rate limit exceeded")
            return

        session_id = msg.get("session_id")
        to_raw = msg.get("to")
        timestamp = msg.get("timestamp")
        ice_ufrag = msg.get("ice_ufrag")
        ice_pwd = msg.get("ice_pwd")
        sig_b64 = msg.get("signature")
        try:
            if not isinstance(session_id, str) or not (1 <= len(session_id) <= 128):
                raise ValueError("session_id must be a non-empty string")
            if not isinstance(to_raw, str):
                raise ValueError("to must be a string")
            to_user = normalize_username(to_raw)
            if not _is_uint64(timestamp):
                raise ValueError("timestamp must be uint64")
            if not isinstance(ice_ufrag, str) or not ice_ufrag:
                raise ValueError("ice_ufrag must be a non-empty string")
            if not isinstance(ice_pwd, str) or not ice_pwd:
                raise ValueError("ice_pwd must be a non-empty string")
            candidates = _validate_candidates(msg.get("candidates"))
            if not isinstance(sig_b64, str):
                raise ValueError("signature must be a string")
            sig_bytes = b64_decode_exact(sig_b64, 64, "signature")
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_request", str(exc))
            return

        if not storage.are_contacts(username, to_user) or storage.is_blocked(to_user, username):
            await _ws_send_error(websocket, "not_contacts", "peers are not mutual contacts")
            return

        sender = storage.get_user(username)
        if sender is None:
            await _ws_send_error(websocket, "unknown_user", "sender not found")
            return

        builder = offer_sign_input if msg_type == "connect_offer" else answer_sign_input
        sign_msg = builder(
            cfg.origin,
            session_id,
            username,
            to_user,
            timestamp,
            ice_ufrag,
            ice_pwd,
            candidates,
        )
        if not verify_ed25519(sender.public_key, sign_msg, sig_bytes):
            await _ws_send_error(websocket, "invalid_signature", f"{msg_type} signature invalid")
            return

        forwarded = {
            "type": msg_type,
            "session_id": session_id,
            "from": username,
            "to": to_user,
            "timestamp": timestamp,
            "ice_ufrag": ice_ufrag,
            "ice_pwd": ice_pwd,
            "candidates": candidates,
            "signature": sig_b64,
        }
        sent = await hub.send_json(to_user, forwarded)
        if not sent:
            await websocket.send_json(
                {"type": "peer_offline", "session_id": session_id, "to": to_user}
            )
        return

    if msg_type == "connect_reject":
        session_id = msg.get("session_id")
        to_raw = msg.get("to")
        timestamp = msg.get("timestamp")
        reason = msg.get("reason")
        sig_b64 = msg.get("signature")
        try:
            if not isinstance(session_id, str) or not (1 <= len(session_id) <= 128):
                raise ValueError("session_id must be a non-empty string")
            if not isinstance(to_raw, str):
                raise ValueError("to must be a string")
            to_user = normalize_username(to_raw)
            if not _is_uint64(timestamp):
                raise ValueError("timestamp must be uint64")
            if not isinstance(reason, str):
                raise ValueError("reason must be a string")
            if not isinstance(sig_b64, str):
                raise ValueError("signature must be a string")
            sig_bytes = b64_decode_exact(sig_b64, 64, "signature")
        except ValueError as exc:
            await _ws_send_error(websocket, "invalid_request", str(exc))
            return

        if not storage.are_contacts(username, to_user) or storage.is_blocked(to_user, username):
            await _ws_send_error(websocket, "not_contacts", "peers are not mutual contacts")
            return

        sender = storage.get_user(username)
        if sender is None:
            await _ws_send_error(websocket, "unknown_user", "sender not found")
            return

        sign_msg = reject_sign_input(
            cfg.origin,
            session_id,
            username,
            to_user,
            timestamp,
            reason,
        )
        if not verify_ed25519(sender.public_key, sign_msg, sig_bytes):
            await _ws_send_error(websocket, "invalid_signature", "connect_reject signature invalid")
            return

        forwarded = {
            "type": "connect_reject",
            "session_id": session_id,
            "from": username,
            "to": to_user,
            "timestamp": timestamp,
            "reason": reason,
            "signature": sig_b64,
        }
        sent = await hub.send_json(to_user, forwarded)
        if not sent:
            await websocket.send_json(
                {"type": "peer_offline", "session_id": session_id, "to": to_user}
            )
        return

    await _ws_send_error(websocket, "unknown_type", f"unsupported message type: {msg_type}")
