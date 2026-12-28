import unittest
from datetime import datetime, timedelta, timezone
from sunrise.active_test import ActiveTestCase, ActiveTestDenied, LocalFixtureAdapter, execute_test
from sunrise.policy import TestAuthorization
NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
def grant(**changes):
    data = dict(principal="rootkey-lab", asset_ids=("lab-web-01",),
                test_classes=("fixture-security-check",), expires_at=NOW+timedelta(hours=1),
                approved=True, risk_budget=1)
    data.update(changes)
    return TestAuthorization(**data)
class ActiveTestRunnerTests(unittest.TestCase):
    def setUp(self):
        self.adapter = LocalFixtureAdapter({"lab-web-01":{"content-security-policy":"default-src 'self'"}})
        self.case = ActiveTestCase("case-01","lab-web-01","fixture-security-check",
                                   "sunrise.local-fixture.v1","inspect_security_headers",1)
    def call_test(self, auth=None, case=None, inventory=("lab-web-01",)):
        return execute_test(case or self.case, auth or grant(), principal="rootkey-lab",
                            inventory_ids=inventory, adapter=self.adapter, now=NOW)
    def test_active_fixture_check_executes_and_emits_digest(self):
        result=self.call_test()
        self.assertEqual(result.status,"completed")
        self.assertEqual(len(result.evidence_sha256),64)
    def test_missing_authorization_denied(self):
        with self.assertRaises(ActiveTestDenied):
            execute_test(self.case,None,principal="rootkey-lab",inventory_ids=("lab-web-01",),adapter=self.adapter,now=NOW)
    def test_out_of_inventory_denied(self):
        with self.assertRaises(ActiveTestDenied): self.call_test(inventory=("other",))
    def test_unapproved_grant_denied(self):
        with self.assertRaises(ActiveTestDenied): self.call_test(auth=grant(approved=False))
    def test_expired_grant_denied(self):
        with self.assertRaises(ActiveTestDenied): self.call_test(auth=grant(expires_at=NOW))
    def test_wrong_principal_denied(self):
        with self.assertRaises(ActiveTestDenied):
            execute_test(self.case,grant(),principal="other",inventory_ids=("lab-web-01",),adapter=self.adapter,now=NOW)
    def test_disallowed_operation_denied(self):
        bad=ActiveTestCase("case-02","lab-web-01","fixture-security-check","sunrise.local-fixture.v1","write_file",1)
        with self.assertRaises(ActiveTestDenied): self.call_test(case=bad)
    def test_unapproved_adapter_denied(self):
        bad=ActiveTestCase("case-03","lab-web-01","fixture-security-check","external.v1","inspect_security_headers",1)
        with self.assertRaises(ActiveTestDenied): self.call_test(case=bad)
if __name__ == "__main__": unittest.main()
