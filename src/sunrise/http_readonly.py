"""Fail-closed read-only HTTPS adapter with signed, one-use approval and durable audit."""
from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class AdapterDenied(ValueError):
    pass


@dataclass(frozen=True)
class RootKeyApproval:
    principal: str
    hostname: str
    method: str
    nonce: str
    expires_at: str
    max_requests: int
    max_response_bytes: int
    max_total_seconds: float
    signature_b64: str

    def payload(self):
        fields = {
            key: getattr(self, key)
            for key in (
                "principal", "hostname", "method", "nonce", "expires_at",
                "max_requests", "max_response_bytes", "max_total_seconds",
            )
        }
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class ReadOnlyHTTPAdapter:
    def __init__(
        self, *, allowlist, approval, rootkey_public_key,
        nonce_store, audit_ledger, timeout=8.0,
    ):
        if not allowlist or any(
            not isinstance(host, str) or host != host.lower() or host.endswith(".")
            for host in allowlist
        ):
            raise AdapterDenied("canonical exact hostname allowlist required")
        self.allowlist = frozenset(allowlist)

        try:
            Ed25519PublicKey.from_public_bytes(rootkey_public_key).verify(
                base64.b64decode(approval.signature_b64, validate=True),
                approval.payload(),
            )
        except Exception as exc:
            raise AdapterDenied("invalid RootKey approval signature") from exc

        if approval.principal != "Adiguna.Sopyan.RootKey" or approval.method != "GET":
            raise AdapterDenied("RootKey identity or GET-only policy rejected")
        if approval.hostname not in self.allowlist:
            raise AdapterDenied("approved host not allowlisted")
        if not isinstance(approval.nonce, str) or len(approval.nonce) < 32:
            raise AdapterDenied("approval nonce invalid")
        try:
            expiry = datetime.fromisoformat(approval.expires_at)
        except (TypeError, ValueError) as exc:
            raise AdapterDenied("approval expiry invalid") from exc
        if expiry.tzinfo is None or datetime.now(timezone.utc) >= expiry:
            raise AdapterDenied("approval expired")
        if type(approval.max_requests) is not int or not 1 <= approval.max_requests <= 10:
            raise AdapterDenied("request budget invalid")
        if type(approval.max_response_bytes) is not int or not 1 <= approval.max_response_bytes <= 262144:
            raise AdapterDenied("response budget invalid")
        if type(approval.max_total_seconds) not in (int, float) or not .1 <= approval.max_total_seconds <= 30:
            raise AdapterDenied("time budget invalid")
        if not callable(getattr(nonce_store, "consume", None)):
            raise AdapterDenied("durable one-use nonce store required")
        if not callable(getattr(audit_ledger, "append", None)) or not callable(getattr(audit_ledger, "verify", None)):
            raise AdapterDenied("durable signed evidence ledger required")

        # Consume only after signature and all policy fields have passed validation.
        try:
            consumed = nonce_store.consume(approval.nonce, approval.expires_at)
        except Exception as exc:
            raise AdapterDenied("approval nonce store unavailable") from exc
        if consumed is not True:
            raise AdapterDenied("approval nonce already consumed or expired")

        self.approval = approval
        self.audit_ledger = audit_ledger
        self.timeout = min(float(timeout), 10.0)
        self.remaining = approval.max_requests
        self.started = time.monotonic()
        self.audit = []

    def _audit(self, event):
        try:
            digest = self.audit_ledger.append(event)
            if self.audit_ledger.verify() is not True:
                raise AdapterDenied("durable evidence ledger verification failed")
        except AdapterDenied:
            raise
        except Exception as exc:
            raise AdapterDenied("durable evidence write failed") from exc
        self.audit.append({"event": event, "payload_sha256": digest})

    def get(self, url):
        if self.remaining <= 0:
            raise AdapterDenied("request count exhausted")
        remaining = self.approval.max_total_seconds - (time.monotonic() - self.started)
        if remaining <= 0:
            raise AdapterDenied("campaign time budget exhausted")
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != self.approval.hostname
            or parsed.hostname not in self.allowlist
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (None, 443)
            or parsed.fragment
            or parsed.hostname.endswith(".")
        ):
            raise AdapterDenied("URL outside exact HTTPS scope")

        self.remaining -= 1
        request = Request(
            url,
            method="GET",
            headers={
                "User-Agent": "SUNRISE-ReadOnly/1.0",
                "Accept": "text/html,application/json",
            },
        )
        opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPSHandler())
        started = time.monotonic()
        try:
            with opener.open(request, timeout=min(self.timeout, remaining)) as response:
                status = response.status
                headers = {key.lower(): value for key, value in response.headers.items()}
                body = response.read(self.approval.max_response_bytes + 1)
        except HTTPError as exc:
            status = exc.code
            headers = {key.lower(): value for key, value in exc.headers.items()}
            body = exc.read(self.approval.max_response_bytes + 1)
        except (URLError, TimeoutError, OSError) as exc:
            self._audit({
                "kind": "http_error",
                "host": parsed.hostname,
                "error": type(exc).__name__,
                "approval_nonce_sha256": hashlib.sha256(self.approval.nonce.encode()).hexdigest(),
            })
            raise AdapterDenied("HTTPS request failed") from exc

        elapsed = time.monotonic() - started
        if time.monotonic() - self.started > self.approval.max_total_seconds:
            raise AdapterDenied("campaign time budget exceeded")
        if len(body) > self.approval.max_response_bytes:
            raise AdapterDenied("response size exceeded")
        digest = hashlib.sha256(body).hexdigest()
        self._audit({
            "kind": "http_get",
            "url": url,
            "status": status,
            "bytes": len(body),
            "body_sha256": digest,
            "elapsed": round(elapsed, 6),
            "approval_nonce_sha256": hashlib.sha256(self.approval.nonce.encode()).hexdigest(),
        })
        return {
            "status": status,
            "bytes": len(body),
            "body_sha256": digest,
            "headers": headers,
            "elapsed": elapsed,
        }
