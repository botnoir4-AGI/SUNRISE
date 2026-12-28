import unittest
from datetime import datetime, timedelta, timezone

from sunrise.policy import TestAuthorization
from sunrise.recon import AssetRecord
from sunrise.attack_path import AttackPathDenied, reason_path


class AttackPathTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.assets = tuple(AssetRecord(x, "web_fixture", "fixture://" + x, "isolated-lab")
                            for x in ("a", "b", "c", "outside"))
        self.auth = TestAuthorization(
            "operator-1", ("a", "b", "c"), ("attack-path-analysis",),
            self.now + timedelta(hours=1), True, 6,
        )
        self.edges = [
            {"from_asset": "a", "to_asset": "b", "evidence_id": "ev-1", "risk": 2},
            {"from_asset": "b", "to_asset": "c", "evidence_id": "ev-2", "risk": 2},
            {"from_asset": "a", "to_asset": "c", "evidence_id": "ev-3", "risk": 3},
        ]

    def test_selects_lowest_risk_evidence_path(self):
        p = reason_path(self.assets[:3], self.edges, self.auth, principal="operator-1",
                        source="a", target="c")
        self.assertEqual(p.asset_ids, ("a", "c"))
        self.assertEqual(p.total_risk, 3)

    def test_rejects_missing_authorization(self):
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], self.edges, None, principal="operator-1",
                        source="a", target="c")

    def test_rejects_wrong_principal(self):
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], self.edges, self.auth, principal="intruder",
                        source="a", target="c")

    def test_rejects_asset_outside_inventory(self):
        edges = self.edges + [{"from_asset": "a", "to_asset": "outside",
                               "evidence_id": "ev-x", "risk": 1}]
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], edges, self.auth, principal="operator-1",
                        source="a", target="c")

    def test_rejects_duplicate_edges(self):
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], self.edges + [self.edges[0]], self.auth,
                        principal="operator-1", source="a", target="c")

    def test_rejects_invalid_risk(self):
        edges = [dict(self.edges[0], risk=True)]
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], edges, self.auth, principal="operator-1",
                        source="a", target="b")

    def test_rejects_hop_limit(self):
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], self.edges[:2], self.auth, principal="operator-1",
                        source="a", target="c", max_hops=1)

    def test_rejects_expired_authorization(self):
        expired = TestAuthorization("operator-1", ("a", "b", "c"),
            ("attack-path-analysis",), self.now - timedelta(seconds=1), True, 6)
        with self.assertRaises(AttackPathDenied):
            reason_path(self.assets[:3], self.edges, expired, principal="operator-1",
                        source="a", target="c")


if __name__ == "__main__":
    unittest.main()
