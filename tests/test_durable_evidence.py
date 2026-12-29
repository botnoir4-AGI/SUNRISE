import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sunrise.durable_evidence import DurableEvidenceLedger, EvidenceLedgerError


class DurableEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "evidence.jsonl"
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def tearDown(self):
        self.tmp.cleanup()

    def ledger(self, signer=True):
        return DurableEvidenceLedger(
            self.path,
            public_key=self.public,
            signer=self.key.sign if signer else None,
        )

    def test_append_and_verify_after_reopen(self):
        ledger = self.ledger()
        first = ledger.append({"case": "fixture-1", "status": "completed"})
        second = ledger.append({"case": "fixture-2", "status": "denied"})
        self.assertNotEqual(first, second)
        self.assertTrue(self.ledger(signer=False).verify())

    def test_tampering_is_detected_after_restart(self):
        self.ledger().append({"case": "fixture-1"})
        rows = self.path.read_text().splitlines()
        item = json.loads(rows[0])
        item["event"]["case"] = "changed"
        self.path.write_text(json.dumps(item) + "\n")
        with self.assertRaises(EvidenceLedgerError):
            self.ledger(signer=False)

    def test_signature_tampering_is_detected(self):
        self.ledger().append({"case": "fixture-1"})
        item = json.loads(self.path.read_text())
        item["signature_b64"] = "A" * 88
        self.path.write_text(json.dumps(item) + "\n")
        with self.assertRaises(EvidenceLedgerError):
            self.ledger(signer=False)

    def test_truncated_final_record_is_rejected(self):
        self.ledger().append({"case": "fixture-1"})
        with self.path.open("ab") as stream:
            stream.write(b'{"partial":')
        with self.assertRaises(EvidenceLedgerError):
            self.ledger(signer=False)

    def test_append_requires_signer(self):
        with self.assertRaises(EvidenceLedgerError):
            self.ledger(signer=False).append({"case": "fixture-1"})

    def test_symlink_path_is_rejected(self):
        target = Path(self.tmp.name) / "target"
        target.write_text("")
        link = Path(self.tmp.name) / "link"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(EvidenceLedgerError):
            DurableEvidenceLedger(link, public_key=self.public)


if __name__ == "__main__":
    unittest.main()
