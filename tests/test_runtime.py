import unittest
from datetime import datetime, timedelta, timezone
from sunrise.active_test import ActiveTestCase, LocalFixtureAdapter
from sunrise.policy import TestAuthorization
from sunrise.runtime import EvidenceLedger, ImpactBudget, RuntimeDenied, run_campaign
NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
def auth():
    return TestAuthorization("lab-root", ("fixture-1",), ("fixture-security-check",),
                             NOW + timedelta(hours=1), True, 3)
def case(risk=1):
    return ActiveTestCase("case-1", "fixture-1", "fixture-security-check",
                          "sunrise.local-fixture.v1", "inspect_security_headers", risk)
def adapter():
    return LocalFixtureAdapter({"fixture-1": {"x-frame-options": "DENY"}})
def budget(**kw):
    values = dict(max_tests=3, max_total_risk=3, max_observation_bytes=2048,
                  deadline=NOW + timedelta(minutes=5))
    values.update(kw)
    return ImpactBudget(**values)
class RuntimeTests(unittest.TestCase):
    def test_campaign_completes_with_verified_ledger(self):
        report = run_campaign([case()], auth(), principal="lab-root",
            inventory_ids=("fixture-1",), adapter=adapter(), budget=budget(), now=NOW)
        self.assertEqual(report.status, "completed")
        self.assertTrue(report.ledger_valid)
        self.assertEqual(len(report.results), 1)
    def test_test_count_budget_rejects_before_execution(self):
        with self.assertRaises(RuntimeDenied):
            run_campaign([case(), case()], auth(), principal="lab-root",
                inventory_ids=("fixture-1",), adapter=adapter(), budget=budget(max_tests=1), now=NOW)
    def test_risk_budget_stops_campaign(self):
        report = run_campaign([case(2), case(2)], auth(), principal="lab-root",
            inventory_ids=("fixture-1",), adapter=adapter(),
            budget=budget(max_total_risk=3), now=NOW)
        self.assertEqual(report.stop_reason, "total_risk_budget_exceeded")
        self.assertEqual(len(report.results), 1)
    def test_expired_deadline_stops_before_execution(self):
        report = run_campaign([case()], auth(), principal="lab-root",
            inventory_ids=("fixture-1",), adapter=adapter(),
            budget=budget(deadline=NOW), now=NOW)
        self.assertEqual(report.stop_reason, "deadline_exceeded")
        self.assertEqual(len(report.results), 0)
    def test_missing_authorization_stops_campaign(self):
        report = run_campaign([case()], None, principal="lab-root",
            inventory_ids=("fixture-1",), adapter=adapter(), budget=budget(), now=NOW)
        self.assertEqual(report.status, "stopped")
        self.assertEqual(len(report.results), 0)
    def test_invalid_budget_rejected(self):
        with self.assertRaises(RuntimeDenied):
            run_campaign([case()], auth(), principal="lab-root",
                inventory_ids=("fixture-1",), adapter=adapter(),
                budget=budget(max_total_risk=-1), now=NOW)
    def test_empty_campaign_is_valid(self):
        report = run_campaign([], auth(), principal="lab-root",
            inventory_ids=("fixture-1",), adapter=adapter(), budget=budget(), now=NOW)
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.results, ())
    def test_ledger_detects_modified_record(self):
        ledger = EvidenceLedger()
        class R:
            case_id, asset_id, status, evidence_sha256 = "c", "a", "completed", "a" * 64
        ledger.append(R())
        self.assertTrue(ledger.verify())
        ledger._records[0] = (ledger._records[0][0] + " ", ledger._records[0][1])
        self.assertFalse(ledger.verify())
if __name__ == "__main__":
    unittest.main()
