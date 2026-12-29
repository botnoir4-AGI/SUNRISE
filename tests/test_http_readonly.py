import base64
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sunrise.durable_evidence import DurableEvidenceLedger
from sunrise.http_readonly import AdapterDenied, ReadOnlyHTTPAdapter, RootKeyApproval
from sunrise.nonce_store import SQLiteNonceStore


class Resp:
    status = 200
    headers = {"Content-Type": "text/plain"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size):
        return b"fixture"


class Opener:
    def __init__(self):
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        return Resp()


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.nonce_store = SQLiteNonceStore(self.root / "nonces.sqlite3")
        self.ledger = DurableEvidenceLedger(
            self.root / "audit.jsonl",
            public_key=self.pub,
            signer=self.key.sign,
        )
        self.approval = self.make_approval("A" * 43)
        self.client = self.make_client(self.approval)

    def tearDown(self):
        self.tmp.cleanup()

    def make_approval(self, nonce):
        unsigned = RootKeyApproval(
            "Adiguna.Sopyan.RootKey",
            "example.test",
            "GET",
            nonce,
            (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            2,
            1024,
            10.0,
            "",
        )
        return RootKeyApproval(
            unsigned.principal,
            unsigned.hostname,
            unsigned.method,
            unsigned.nonce,
            unsigned.expires_at,
            unsigned.max_requests,
            unsigned.max_response_bytes,
            unsigned.max_total_seconds,
            base64.b64encode(self.key.sign(unsigned.payload())).decode(),
        )

    def make_client(self, approval, nonce_store=None):
        return ReadOnlyHTTPAdapter(
            allowlist=("example.test",),
            approval=approval,
            rootkey_public_key=self.pub,
            nonce_store=nonce_store or self.nonce_store,
            audit_ledger=self.ledger,
        )

    def test_get_only_and_durable_signed_audit(self):
        opener = Opener()
        with patch("sunrise.http_readonly.build_opener", return_value=opener):
            result = self.client.get("https://example.test/")
        request, _ = opener.calls[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertNotIn("Authorization", request.headers)
        self.assertNotIn("Cookie", request.headers)
        self.assertEqual(result["status"], 200)
        self.assertTrue(self.ledger.verify())
        record = json.loads((self.root / "audit.jsonl").read_text().splitlines()[0])
        payload = json.dumps(
            {"schema": "sunrise.evidence.v1", "previous": record["previous"], "event": record["event"]},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        self.assertEqual(record["payload_sha256"], __import__("hashlib").sha256(payload).hexdigest())
        Ed25519PublicKey.from_public_bytes(self.pub).verify(
            base64.b64decode(record["signature_b64"]), payload
        )
        reopened = DurableEvidenceLedger(self.root / "audit.jsonl", public_key=self.pub)
        self.assertTrue(reopened.verify())

    def test_exact_host_and_https_only(self):
        for url in (
            "https://sub.example.test/",
            "https://example.test.evil/",
            "http://example.test/",
            "https://u:p@example.test/",
            "https://example.test:444/",
        ):
            with self.assertRaises(AdapterDenied):
                self.client.get(url)

    def test_tampered_approval_denied(self):
        bad = RootKeyApproval(
            self.approval.principal,
            self.approval.hostname,
            "POST",
            self.approval.nonce,
            self.approval.expires_at,
            2,
            1024,
            10.0,
            self.approval.signature_b64,
        )
        with self.assertRaises(AdapterDenied):
            self.make_client(bad)

    def test_budget_enforced(self):
        self.client.remaining = 0
        with self.assertRaises(AdapterDenied):
            self.client.get("https://example.test/")

    def test_redirect_is_not_followed(self):
        class Redirect(Resp):
            status = 302
            headers = {"Location": "https://outside.invalid/"}

        opener = Opener()
        opener.open = lambda request, timeout: (opener.calls.append((request, timeout)) or Redirect())
        with patch("sunrise.http_readonly.build_opener", return_value=opener):
            result = self.client.get("https://example.test/")
        self.assertEqual(result["status"], 302)
        self.assertEqual(len(opener.calls), 1)

    def test_signed_approval_replay_denied(self):
        with self.assertRaises(AdapterDenied):
            self.make_client(self.approval)

    def test_nonce_replay_denied_after_store_reopen(self):
        reopened_store = SQLiteNonceStore(self.root / "nonces.sqlite3")
        with self.assertRaises(AdapterDenied):
            self.make_client(self.approval, nonce_store=reopened_store)


if __name__ == "__main__":
    unittest.main()
