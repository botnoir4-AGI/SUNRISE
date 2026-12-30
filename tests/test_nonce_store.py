import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sunrise.nonce_store import NonceStoreError, SQLiteNonceStore


class SQLiteNonceStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "nonce.sqlite3"
        self.store = SQLiteNonceStore(self.path)
        self.expiry = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()

    def tearDown(self):
        self.tmp.cleanup()

    def test_nonce_consumed_once(self):
        nonce = "N" * 43
        self.assertTrue(self.store.consume(nonce, self.expiry))
        self.assertFalse(self.store.consume(nonce, self.expiry))

    def test_replay_rejected_after_reopen(self):
        nonce = "R" * 43
        self.assertTrue(self.store.consume(nonce, self.expiry))
        reopened = SQLiteNonceStore(self.path)
        self.assertFalse(reopened.consume(nonce, self.expiry))

    def test_concurrent_duplicate_consumption_has_one_winner(self):
        nonce = "C" * 43
        stores = [SQLiteNonceStore(self.path) for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda store: store.consume(nonce, self.expiry), stores))
        self.assertEqual(sum(results), 1)

    def test_expired_nonce_rejected(self):
        expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        self.assertFalse(self.store.consume("E" * 43, expired))

    def test_naive_expiry_rejected(self):
        with self.assertRaises(NonceStoreError):
            self.store.consume("T" * 43, "2030-01-01T00:00:00")

    def test_invalid_nonce_rejected(self):
        with self.assertRaises(NonceStoreError):
            self.store.consume("short", self.expiry)


if __name__ == "__main__":
    unittest.main()
