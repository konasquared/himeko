"""SQLite persistence layer for the Himeko directory server."""

from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator


class StorageError(Exception):
    """Base error for storage operations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ConflictError(StorageError):
    pass


class NotFoundError(StorageError):
    pass


class ChallengeError(StorageError):
    pass


class AuthError(StorageError):
    pass


class ValidationError(StorageError):
    pass


class BlockedError(StorageError):
    pass


class QueueFullError(StorageError):
    pass


@dataclass(frozen=True)
class RotationRecord:
    old_public_key: bytes
    new_public_key: bytes
    timestamp: int
    sig_old: bytes
    sig_new: bytes


@dataclass(frozen=True)
class UserRecord:
    username: str
    public_key: bytes
    rotation: RotationRecord | None


@dataclass(frozen=True)
class PendingContactRequest:
    request_id: str
    from_user: str
    to_user: str
    public_key: bytes
    timestamp: int
    signature: bytes
    expires_at: float


@dataclass(frozen=True)
class PendingContactAccept:
    request_id: str
    from_user: str
    to_user: str
    public_key: bytes
    timestamp: int
    signature: bytes
    expires_at: float


class DirectoryStorage:
    """Thread-safe SQLite storage for users, challenges, contacts, blocks, and signaling queues."""

    def __init__(
        self,
        db_path: str | Path = "himeko_dir.db",
        *,
        pending_request_ttl: int = 7 * 86400,
        max_pending_requests_per_recipient: int = 100,
        max_pending_requests_per_sender: int = 50,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db_path = str(db_path)
        self._pending_request_ttl = pending_request_ttl
        self._max_per_recipient = max_pending_requests_per_recipient
        self._max_per_sender = max_pending_requests_per_sender
        self._clock = clock
        self._lock = threading.RLock()

        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            self._db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA busy_timeout = 5000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    public_key BLOB NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS key_rotations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    old_public_key BLOB NOT NULL,
                    new_public_key BLOB NOT NULL,
                    timestamp INTEGER NOT NULL,
                    sig_old BLOB NOT NULL,
                    sig_new BLOB NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_key_rotations_user
                    ON key_rotations(username, id DESC);

                CREATE TABLE IF NOT EXISTS challenges (
                    nonce BLOB PRIMARY KEY,
                    kind TEXT NOT NULL,
                    username TEXT,
                    public_key BLOB,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_challenges_expires
                    ON challenges(expires_at);

                CREATE TABLE IF NOT EXISTS contacts (
                    user_lo TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    user_hi TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (user_lo, user_hi),
                    CHECK (user_lo < user_hi)
                );

                CREATE TABLE IF NOT EXISTS blocks (
                    blocker TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    blocked TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (blocker, blocked)
                );

                CREATE TABLE IF NOT EXISTS pending_contact_requests (
                    request_id TEXT PRIMARY KEY,
                    from_user TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    to_user TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    public_key BLOB NOT NULL,
                    timestamp INTEGER NOT NULL,
                    signature BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_pcr_to
                    ON pending_contact_requests(to_user, created_at);
                CREATE INDEX IF NOT EXISTS idx_pcr_from
                    ON pending_contact_requests(from_user);
                CREATE INDEX IF NOT EXISTS idx_pcr_expires
                    ON pending_contact_requests(expires_at);

                CREATE TABLE IF NOT EXISTS pending_contact_accepts (
                    request_id TEXT PRIMARY KEY,
                    from_user TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    to_user TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    public_key BLOB NOT NULL,
                    timestamp INTEGER NOT NULL,
                    signature BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_pca_to
                    ON pending_contact_accepts(to_user, created_at);
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
            except Exception:
                cur.execute("ROLLBACK")
                raise
            else:
                cur.execute("COMMIT")
            finally:
                cur.close()

    @staticmethod
    def _pair(a: str, b: str) -> tuple[str, str]:
        return (a, b) if a < b else (b, a)

    def user_exists(self, username: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            return row is not None

    def get_user(self, username: str) -> UserRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT username, public_key FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if row is None:
                return None
            rot_row = self._conn.execute(
                """
                SELECT old_public_key, new_public_key, timestamp, sig_old, sig_new
                FROM key_rotations
                WHERE username = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (username,),
            ).fetchone()
            rotation = (
                RotationRecord(
                    old_public_key=bytes(rot_row["old_public_key"]),
                    new_public_key=bytes(rot_row["new_public_key"]),
                    timestamp=int(rot_row["timestamp"]),
                    sig_old=bytes(rot_row["sig_old"]),
                    sig_new=bytes(rot_row["sig_new"]),
                )
                if rot_row is not None
                else None
            )
            return UserRecord(
                username=str(row["username"]),
                public_key=bytes(row["public_key"]),
                rotation=rotation,
            )

    def list_usernames(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT username FROM users ORDER BY username ASC"
            ).fetchall()
            return [str(r["username"]) for r in rows]

    def create_register_challenge(
        self,
        username: str,
        public_key: bytes,
        nonce: bytes,
        ttl_seconds: int = 60,
    ) -> int:
        now = self._clock()
        expires_at = now + ttl_seconds
        with self._tx() as cur:
            # Prune stale challenges older than 5 minutes past expiry.
            cur.execute("DELETE FROM challenges WHERE expires_at <= ?", (now - 300,))
            existing = cur.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if existing is not None:
                raise ConflictError("username_taken", "username is already registered")
            cur.execute(
                """
                INSERT INTO challenges (nonce, kind, username, public_key, expires_at, used)
                VALUES (?, 'register', ?, ?, ?, 0)
                """,
                (nonce, username, public_key, expires_at),
            )
        return int(expires_at)

    def consume_register_challenge_and_create_user(
        self,
        username: str,
        public_key: bytes,
        nonce: bytes,
        verify_signature: Callable[[], bool],
    ) -> UserRecord:
        now = self._clock()
        with self._tx() as cur:
            row = cur.execute(
                """
                SELECT kind, username, public_key, expires_at, used
                FROM challenges
                WHERE nonce = ?
                """,
                (nonce,),
            ).fetchone()
            if row is None or row["kind"] != "register":
                raise ChallengeError("invalid_challenge", "challenge does not exist")
            if row["username"] != username or bytes(row["public_key"]) != public_key:
                raise ChallengeError(
                    "invalid_challenge",
                    "challenge does not match username or public key",
                )
            if int(row["used"]) != 0:
                raise ChallengeError("challenge_used", "challenge has already been used")
            if now >= float(row["expires_at"]):
                raise ChallengeError("challenge_expired", "challenge has expired")
            cur.execute("UPDATE challenges SET used = 1 WHERE nonce = ?", (nonce,))

        if not verify_signature():
            raise AuthError("invalid_signature", "registration signature verification failed")

        with self._tx() as cur:
            if (
                cur.execute(
                    "SELECT 1 FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                is not None
            ):
                raise ConflictError("username_taken", "username is already registered")
            cur.execute(
                "INSERT INTO users (username, public_key, created_at) VALUES (?, ?, ?)",
                (username, public_key, now),
            )
        return UserRecord(username=username, public_key=public_key, rotation=None)

    def create_ws_auth_challenge(self, nonce: bytes, ttl_seconds: int = 30) -> float:
        now = self._clock()
        expires_at = now + ttl_seconds
        with self._tx() as cur:
            cur.execute("DELETE FROM challenges WHERE expires_at <= ?", (now - 300,))
            cur.execute(
                """
                INSERT INTO challenges (nonce, kind, username, public_key, expires_at, used)
                VALUES (?, 'ws_auth', NULL, NULL, ?, 0)
                """,
                (nonce, expires_at),
            )
        return expires_at

    def consume_ws_auth_challenge(
        self,
        nonce: bytes,
        username: str,
        verify_signature: Callable[[bytes], bool],
    ) -> UserRecord:
        now = self._clock()
        with self._tx() as cur:
            row = cur.execute(
                """
                SELECT kind, expires_at, used
                FROM challenges
                WHERE nonce = ?
                """,
                (nonce,),
            ).fetchone()
            if row is None or row["kind"] != "ws_auth":
                raise ChallengeError("invalid_challenge", "auth challenge does not exist")
            if int(row["used"]) != 0:
                raise ChallengeError("challenge_used", "auth challenge has already been used")
            if now >= float(row["expires_at"]):
                raise ChallengeError("challenge_expired", "auth challenge has expired")
            cur.execute("UPDATE challenges SET used = 1 WHERE nonce = ?", (nonce,))

        user = self.get_user(username)
        if user is None:
            raise NotFoundError("unknown_user", "user is not registered")
        if not verify_signature(user.public_key):
            raise AuthError("invalid_signature", "ws auth signature verification failed")
        return user

    def rotate_key(
        self,
        username: str,
        new_public_key: bytes,
        timestamp: int,
        sig_old: bytes,
        sig_new: bytes,
        verify_signatures: Callable[[bytes, bytes], bool],
    ) -> tuple[UserRecord, list[str]]:
        now = self._clock()
        with self._tx() as cur:
            user_row = cur.execute(
                "SELECT public_key FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if user_row is None:
                raise NotFoundError("user_not_found", "user does not exist")
            old_public_key = bytes(user_row["public_key"])
            if new_public_key == old_public_key:
                raise ValidationError(
                    "same_key",
                    "new_public_key must differ from current public_key",
                )
            prev_rot = cur.execute(
                """
                SELECT timestamp FROM key_rotations
                WHERE username = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (username,),
            ).fetchone()
            if prev_rot is not None and timestamp <= int(prev_rot["timestamp"]):
                raise ValidationError(
                    "stale_rotation_timestamp",
                    "rotation timestamp must be newer than prior rotation",
                )
            if not verify_signatures(old_public_key, new_public_key):
                raise AuthError(
                    "invalid_signature",
                    "key rotation dual signatures failed verification",
                )
            cur.execute(
                "UPDATE users SET public_key = ? WHERE username = ?",
                (new_public_key, username),
            )
            cur.execute(
                """
                INSERT INTO key_rotations (
                    username, old_public_key, new_public_key, timestamp, sig_old, sig_new, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (username, old_public_key, new_public_key, timestamp, sig_old, sig_new, now),
            )
        contacts = self.get_contacts(username)
        rotation = RotationRecord(
            old_public_key=old_public_key,
            new_public_key=new_public_key,
            timestamp=timestamp,
            sig_old=sig_old,
            sig_new=sig_new,
        )
        return UserRecord(username=username, public_key=new_public_key, rotation=rotation), contacts

    def get_contacts(self, username: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT CASE WHEN user_lo = ? THEN user_hi ELSE user_lo END AS contact
                FROM contacts
                WHERE user_lo = ? OR user_hi = ?
                ORDER BY contact ASC
                """,
                (username, username, username),
            ).fetchall()
            return [str(r["contact"]) for r in rows]

    def are_contacts(self, user_a: str, user_b: str) -> bool:
        if user_a == user_b:
            return False
        lo, hi = self._pair(user_a, user_b)
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM contacts WHERE user_lo = ? AND user_hi = ?",
                (lo, hi),
            ).fetchone()
            return row is not None

    def is_blocked(self, blocker: str, blocked: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM blocks WHERE blocker = ? AND blocked = ?",
                (blocker, blocked),
            ).fetchone()
            return row is not None

    def remove_and_block_contact(self, blocker: str, target: str) -> bool:
        """Remove mutual contact (if any), clear pending requests/accepts, and block target."""
        now = self._clock()
        lo, hi = self._pair(blocker, target)
        with self._tx() as cur:
            if cur.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (target,),
            ).fetchone() is None:
                raise NotFoundError("user_not_found", "target user does not exist")
            res = cur.execute(
                "DELETE FROM contacts WHERE user_lo = ? AND user_hi = ?",
                (lo, hi),
            )
            was_contact = res.rowcount > 0
            cur.execute(
                """
                DELETE FROM pending_contact_requests
                WHERE (from_user = ? AND to_user = ?) OR (from_user = ? AND to_user = ?)
                """,
                (blocker, target, target, blocker),
            )
            cur.execute(
                """
                DELETE FROM pending_contact_accepts
                WHERE (from_user = ? AND to_user = ?) OR (from_user = ? AND to_user = ?)
                """,
                (blocker, target, target, blocker),
            )
            cur.execute(
                """
                INSERT OR REPLACE INTO blocks (blocker, blocked, created_at)
                VALUES (?, ?, ?)
                """,
                (blocker, target, now),
            )
            return was_contact

    def add_pending_contact_request(
        self,
        request_id: str,
        from_user: str,
        to_user: str,
        public_key: bytes,
        timestamp: int,
        signature: bytes,
    ) -> PendingContactRequest:
        now = self._clock()
        expires_at = now + self._pending_request_ttl
        with self._tx() as cur:
            cur.execute(
                "DELETE FROM pending_contact_requests WHERE expires_at <= ?",
                (now,),
            )
            if cur.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (to_user,),
            ).fetchone() is None:
                raise NotFoundError("user_not_found", "recipient user does not exist")

            if cur.execute(
                "SELECT 1 FROM blocks WHERE blocker = ? AND blocked = ?",
                (to_user, from_user),
            ).fetchone() is not None:
                raise BlockedError("blocked", "recipient has blocked sender")

            lo, hi = self._pair(from_user, to_user)
            if cur.execute(
                "SELECT 1 FROM contacts WHERE user_lo = ? AND user_hi = ?",
                (lo, hi),
            ).fetchone() is not None:
                raise ConflictError("already_contacts", "users are already contacts")

            if cur.execute(
                "SELECT 1 FROM pending_contact_requests WHERE request_id = ?",
                (request_id,),
            ).fetchone() is not None:
                raise ConflictError("duplicate_request", "request_id already exists")

            sender_count = int(
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM pending_contact_requests WHERE from_user = ?",
                    (from_user,),
                ).fetchone()["cnt"]
            )
            if sender_count >= self._max_per_sender:
                raise QueueFullError(
                    "sender_queue_full",
                    "sender pending contact request limit reached",
                )

            recipient_count = int(
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM pending_contact_requests WHERE to_user = ?",
                    (to_user,),
                ).fetchone()["cnt"]
            )
            if recipient_count >= self._max_per_recipient:
                raise QueueFullError(
                    "recipient_queue_full",
                    "recipient pending contact request limit reached",
                )

            # Sending a new request clears any prior block placed by sender on recipient.
            cur.execute(
                "DELETE FROM blocks WHERE blocker = ? AND blocked = ?",
                (from_user, to_user),
            )
            cur.execute(
                """
                INSERT INTO pending_contact_requests (
                    request_id, from_user, to_user, public_key, timestamp, signature, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (request_id, from_user, to_user, public_key, timestamp, signature, now, expires_at),
            )
        return PendingContactRequest(
            request_id=request_id,
            from_user=from_user,
            to_user=to_user,
            public_key=public_key,
            timestamp=timestamp,
            signature=signature,
            expires_at=expires_at,
        )

    def get_pending_contact_requests_for(self, username: str) -> list[PendingContactRequest]:
        now = self._clock()
        with self._tx() as cur:
            cur.execute(
                "DELETE FROM pending_contact_requests WHERE expires_at <= ?",
                (now,),
            )
            rows = cur.execute(
                """
                SELECT request_id, from_user, to_user, public_key, timestamp, signature, expires_at
                FROM pending_contact_requests
                WHERE to_user = ?
                ORDER BY created_at ASC
                """,
                (username,),
            ).fetchall()
            return [
                PendingContactRequest(
                    request_id=str(r["request_id"]),
                    from_user=str(r["from_user"]),
                    to_user=str(r["to_user"]),
                    public_key=bytes(r["public_key"]),
                    timestamp=int(r["timestamp"]),
                    signature=bytes(r["signature"]),
                    expires_at=float(r["expires_at"]),
                )
                for r in rows
            ]

    def accept_contact_request(
        self,
        request_id: str,
        accepter: str,
        requester: str,
    ) -> None:
        now = self._clock()
        lo, hi = self._pair(accepter, requester)
        with self._tx() as cur:
            cur.execute(
                "DELETE FROM pending_contact_requests WHERE expires_at <= ?",
                (now,),
            )
            if cur.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (requester,),
            ).fetchone() is None:
                raise NotFoundError("user_not_found", "requester user does not exist")

            if cur.execute(
                "SELECT 1 FROM blocks WHERE blocker = ? AND blocked = ?",
                (requester, accepter),
            ).fetchone() is not None:
                raise BlockedError("blocked", "requester has blocked accepter")

            row = cur.execute(
                """
                SELECT 1 FROM pending_contact_requests
                WHERE request_id = ? AND from_user = ? AND to_user = ?
                """,
                (request_id, requester, accepter),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    "request_not_found",
                    "no active pending contact request matches request_id",
                )

            cur.execute(
                "DELETE FROM pending_contact_requests WHERE request_id = ?",
                (request_id,),
            )
            # Clear reciprocal pending request if any existed.
            cur.execute(
                """
                DELETE FROM pending_contact_requests
                WHERE from_user = ? AND to_user = ?
                """,
                (accepter, requester),
            )
            cur.execute(
                "DELETE FROM blocks WHERE blocker = ? AND blocked = ?",
                (accepter, requester),
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO contacts (user_lo, user_hi, created_at)
                VALUES (?, ?, ?)
                """,
                (lo, hi, now),
            )

    def reject_contact_request(self, request_id: str, rejecter: str, requester: str) -> None:
        now = self._clock()
        with self._tx() as cur:
            cur.execute(
                "DELETE FROM pending_contact_requests WHERE expires_at <= ?",
                (now,),
            )
            res = cur.execute(
                """
                DELETE FROM pending_contact_requests
                WHERE request_id = ? AND from_user = ? AND to_user = ?
                """,
                (request_id, requester, rejecter),
            )
            if res.rowcount == 0:
                raise NotFoundError(
                    "request_not_found",
                    "no active pending contact request matches request_id",
                )

    def queue_pending_contact_accept(
        self,
        request_id: str,
        from_user: str,
        to_user: str,
        public_key: bytes,
        timestamp: int,
        signature: bytes,
    ) -> None:
        now = self._clock()
        expires_at = now + self._pending_request_ttl
        with self._tx() as cur:
            cur.execute(
                "DELETE FROM pending_contact_accepts WHERE expires_at <= ?",
                (now,),
            )
            cur.execute(
                """
                INSERT OR REPLACE INTO pending_contact_accepts (
                    request_id, from_user, to_user, public_key, timestamp, signature, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (request_id, from_user, to_user, public_key, timestamp, signature, now, expires_at),
            )

    def pop_pending_contact_accepts_for(self, username: str) -> list[PendingContactAccept]:
        now = self._clock()
        with self._tx() as cur:
            cur.execute(
                "DELETE FROM pending_contact_accepts WHERE expires_at <= ?",
                (now,),
            )
            rows = cur.execute(
                """
                SELECT request_id, from_user, to_user, public_key, timestamp, signature, expires_at
                FROM pending_contact_accepts
                WHERE to_user = ?
                ORDER BY created_at ASC
                """,
                (username,),
            ).fetchall()
            cur.execute(
                "DELETE FROM pending_contact_accepts WHERE to_user = ?",
                (username,),
            )
            return [
                PendingContactAccept(
                    request_id=str(r["request_id"]),
                    from_user=str(r["from_user"]),
                    to_user=str(r["to_user"]),
                    public_key=bytes(r["public_key"]),
                    timestamp=int(r["timestamp"]),
                    signature=bytes(r["signature"]),
                    expires_at=float(r["expires_at"]),
                )
                for r in rows
            ]
