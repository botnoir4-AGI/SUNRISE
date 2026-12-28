"""Bounded active checks against local synthetic fixtures."""
from dataclasses import dataclass
from datetime import datetime
import hashlib, json
from .policy import TestAuthorization, authorize

class ActiveTestDenied(ValueError):
    pass

@dataclass(frozen=True)
class ActiveTestCase:
    case_id: str
    asset_id: str
    test_class: str
    adapter_id: str
    operation: str
    risk: int

@dataclass(frozen=True)
class ActiveTestResult:
    case_id: str
    asset_id: str
    status: str
    observation: dict
    evidence_sha256: str

class LocalFixtureAdapter:
    adapter_id = "sunrise.local-fixture.v1"
    allowed_operations = frozenset({"inspect_security_headers"})
    def __init__(self, fixtures):
        self.fixtures = {key: dict(value) for key, value in fixtures.items()}
    def execute(self, asset_id, operation):
        if operation not in self.allowed_operations:
            raise ActiveTestDenied("operation denied by adapter allowlist")
        if asset_id not in self.fixtures:
            raise ActiveTestDenied("fixture not found")
        return {"security_headers": dict(sorted(self.fixtures[asset_id].items()))}

def execute_test(case, authorization, *, principal, inventory_ids, adapter, now=None):
    if case.asset_id not in inventory_ids:
        raise ActiveTestDenied("asset outside inventory")
    if case.adapter_id != adapter.adapter_id or case.adapter_id != "sunrise.local-fixture.v1":
        raise ActiveTestDenied("adapter not approved")
    if case.operation != "inspect_security_headers" or case.test_class != "fixture-security-check":
        raise ActiveTestDenied("test type not approved")
    if not authorize(authorization, principal=principal, asset_id=case.asset_id,
                     test_class=case.test_class, estimated_risk=case.risk, now=now):
        raise ActiveTestDenied("authorization denied")
    observation = adapter.execute(case.asset_id, case.operation)
    payload = json.dumps({"case": case.case_id, "asset": case.asset_id,
                          "observation": observation}, sort_keys=True, separators=(",", ":"))
    return ActiveTestResult(case.case_id, case.asset_id, "completed", observation,
                            hashlib.sha256(payload.encode()).hexdigest())
