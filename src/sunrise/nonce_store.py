"""Durable, atomic one-use nonce consumption for signed approvals."""
from __future__ import annotations

import hashlib
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


class NonceStoreError(ValueError):
    pass


class SQLiteNonceStore:
    """SQLite-backed one-use nonce registry; duplicate consumption fails closed."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise NonceStoreError("nonce database path must not be a symlink")
        with closing(self._connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS consumed_nonces ("
                "nonce_sha256 TEXT PRIMARY KEY, expires_at TEXT NOT NULL, consumed_at TEXT NOT NULL)"
            )
            db.commit()

    def _connect(self):
        db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def consume(self, nonce: str, expires_at: str, *, now: datetime | None = None) -> bool:
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            raise NonceStoreError("nonce format invalid")
        try:
            expiry = datetime.fromisoformat(expires_at)
        except (TypeError, ValueError) as exc:
            raise NonceStoreError("approval expiry invalid") from exc
        now = now or datetime.now(timezone.utc)
        if expiry.tzinfo is None or now.tzinfo is None:
            raise NonceStoreError("timezone-aware timestamps required")
        if now.astimezone(timezone.utc) >= expiry.astimezone(timezone.utc):
            return False
        digest = hashlib.sha256(nonce.encode("ascii")).hexdigest()
        consumed = now.astimezone(timezone.utc).isoformat()
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "INSERT INTO consumed_nonces(nonce_sha256, expires_at, consumed_at) VALUES(?,?,?)",
                    (digest, expiry.astimezone(timezone.utc).isoformat(), consumed),
                )
                db.commit()
            return True
        except sqlite3.IntegrityError:
            return False
