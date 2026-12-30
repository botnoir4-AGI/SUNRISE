"""Durable, tamper-evident Ed25519-signed evidence ledger.

The private signing key is never loaded here. Callers inject a signer backed by
an authorized local key provider (for production, the RootKey broker).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from cryptography.exceptions import InvalidSignature
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_ZERO = "0" * 64
_LOCK = threading.RLock()


class EvidenceLedgerError(ValueError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class DurableEvidenceLedger:
    """Append-only JSONL ledger; every entry signs its predecessor and event."""

    def __init__(self, path: str | os.PathLike, *, public_key: bytes,
                 signer: Callable[[bytes], bytes] | None = None):
        self.path = Path(path)
        self.public_key = Ed25519PublicKey.from_public_bytes(public_key)
        self.signer = signer
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise EvidenceLedgerError("ledger path must not be a symlink")
        if not self.path.exists():
            # Exclusive creation avoids silently replacing an existing ledger.
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        if not self.verify():
            raise EvidenceLedgerError("existing evidence ledger failed verification")

    @staticmethod
    def _signed_payload(previous: str, event: dict) -> bytes:
        return _canonical({"schema": "sunrise.evidence.v1", "previous": previous, "event": event})

    def _read(self) -> list[dict]:
        if not self.path.exists():
            return []
        records = []
        with self.path.open("rb") as stream:
            for line_number, raw in enumerate(stream, 1):
                if not raw.endswith(b"\n"):
                    raise EvidenceLedgerError(f"truncated ledger line {line_number}")
                try:
                    item = json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise EvidenceLedgerError(f"invalid JSON at line {line_number}") from exc
                if not isinstance(item, dict):
                    raise EvidenceLedgerError(f"invalid record at line {line_number}")
                records.append(item)
        return records

    @contextmanager
    def _file_lock(self):
        lock_path = self.path.with_name(self.path.name + ".lock")
        with lock_path.open("a+b") as lock_file:
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\\0")
                lock_file.flush()
            lock_file.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _verify_unlocked(self) -> bool:
        previous = _ZERO
        try:
            for item in self._read():
                if set(item) != {"schema", "previous", "event", "payload_sha256", "signature_b64"}:
                    return False
                if item["schema"] != "sunrise.evidence.v1" or item["previous"] != previous:
                    return False
                if not isinstance(item["event"], dict):
                    return False
                payload = self._signed_payload(previous, item["event"])
                digest = hashlib.sha256(payload).hexdigest()
                if digest != item["payload_sha256"]:
                    return False
                signature = base64.b64decode(item["signature_b64"], validate=True)
                self.public_key.verify(signature, payload)
                previous = digest
            return True
        except (OSError, ValueError, TypeError, InvalidSignature):
            return False

    def verify(self) -> bool:
        with _LOCK, self._file_lock():
            return self._verify_unlocked()

    def append(self, event: dict) -> str:
        if self.signer is None:
            raise EvidenceLedgerError("authorized signing provider is required")
        if not isinstance(event, dict):
            raise EvidenceLedgerError("event must be a JSON object")
        # Reject non-JSON values before asking the signing provider to sign.
        _canonical(event)
        with _LOCK, self._file_lock():
            if self.path.is_symlink() or not self._verify_unlocked():
                raise EvidenceLedgerError("ledger integrity check failed before append")
            records = self._read()
            previous = records[-1]["payload_sha256"] if records else _ZERO
            payload = self._signed_payload(previous, event)
            signature = self.signer(payload)
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise EvidenceLedgerError("signing provider did not return an Ed25519 signature")
            record = {
                "schema": "sunrise.evidence.v1",
                "previous": previous,
                "event": event,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "signature_b64": base64.b64encode(signature).decode("ascii"),
            }
            encoded = _canonical(record) + b"\n"
            with self.path.open("ab") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            if not self._verify_unlocked():
                raise EvidenceLedgerError("post-append ledger verification failed")
            return record["payload_sha256"]
