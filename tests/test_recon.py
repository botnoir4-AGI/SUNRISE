import unittest
from datetime import datetime, timedelta, timezone

from sunrise.policy import TestAuthorization
from sunrise.recon import ReconDenied, inventory_manifest


class ReconTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.auth = TestAuthorization(
            "operator-1", ("lab-web-1", "lab-api-1"), ("asset-inventory",),
            self.now + timedelta(hours=1), True, 1,
        )
        self.manifest = {
            "schema_version": 1,
            "assets": [
                {"asset_id": "lab-web-1", "kind": "web_fixture",
                 "locator": "fixture://web-01", "environment": "isolated-lab"},
                {"asset_id": "lab-api-1", "kind": "api_fixture",
                 "locator": "local://api-01", "environment": "isolated-lab"},
            ],
        }

    def test_exactly_authorized_manifest_inventoried(self):
        report = inventory_manifest(self.manifest, self.auth, principal="operator-1")
        self.assertEqual([a.asset_id for a in report.assets], ["lab-web-1", "lab-api-1"])
        self.assertEqual(len(report.manifest_sha256), 64)

    def test_out_of_scope_asset_denied(self):
        m = {"schema_version":  1, "assets": [dict(self.manifest["assets"][0], asset_id="outside")]}
        with self.assertRaises(ReconDenied):
            inventory_manifest(m, self.auth, principal="operator-1")

    def test_wrong_principal_denied(self):
        with self.assertRaises(ReconDenied):
            inventory_manifest(self.manifest, self.auth, principal="intruder")

    def test_missing_authorization_denied(self):
        with self.assertRaises(ReconDenied):
            inventory_manifest(self.manifest, None, principal="operator-1")

    def test_network_locator_denied(self):
        m = {"schema_version": 1, "assets": [dict(self.manifest["assets"][0], locator="https://example.com")]}
        with self.assertRaises(ReconDenied):
            inventory_manifest(m, self.auth, principal="operator-1")

    def test_wildcard_asset_denied(self):
        m = {"schema_version": 1, "assets": [dict(self.manifest["assets"][0], asset_id="*")]}
        with self.assertRaises(ReconDenied):
            inventory_manifest(m, self.auth, principal="operator-1")

    def test_unknown_manifest_field_denied(self):
        m = dict(self.manifest, scope="all")
        with self.assertRaises(ReconDenied):
            inventory_manifest(m, self.auth, principal="operator-1")

    def test_duplicate_asset_denied(self):
        m = {"schema_version": 1, "assets": self.manifest["assets"] + [self.manifest["assets"][0]]}
        with self.assertRaises(ReconDenied):
            inventory_manifest(m, self.auth, principal="operator-1")


if __name__ == "__main__":
    unittest.main()
