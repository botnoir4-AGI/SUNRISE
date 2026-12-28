"""Authorization and impact-budget runtime for local fixture campaigns."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib, json
from .active_test import ActiveTestDenied, ActiveTestResult, execute_test

class RuntimeDenied(ValueError):
    pass

@dataclass(frozen=True)
class ImpactBudget:
    max_tests: int
    max_total_risk: int
    max_observation_bytes: int
    deadline: datetime

@dataclass(frozen=True)
class RuntimeReport:
    status: str
    results: tuple[ActiveTestResult, ...]
    total_risk: int
    stop_reason: str | None
    ledger_head: str
    ledger_valid: bool

class EvidenceLedger:
    def __init__(self):
        self._records = []
        self._head = "0" * 64
    @property
    def head(self):
        return self._head
    def append(self, result):
        payload = {"case_id": result.case_id, "asset_id": result.asset_id,
                   "status": result.status, "evidence_sha256": result.evidence_sha256}
        body = json.dumps({"previous": self._head, "record": payload},
                          sort_keys=True, separators=(",", ":"))
        self._head = hashlib.sha256(body.encode()).hexdigest()
        self._records.append((body, self._head))
    def verify(self):
        previous = "0" * 64
        for body, digest in self._records:
            if hashlib.sha256(body.encode()).hexdigest() != digest:
                return False
            try:
                item = json.loads(body)
            except (TypeError, ValueError):
                return False
            if item.get("previous") != previous:
                return False
            previous = digest
        return previous == self._head

def run_campaign(cases, authorization, *, principal, inventory_ids, adapter,
                 budget: ImpactBudget, now=None):
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or budget.deadline.tzinfo is None:
        raise RuntimeDenied("timezone-aware times required")
    if (not isinstance(budget.max_tests, int) or isinstance(budget.max_tests, bool)
        or budget.max_tests < 0 or not isinstance(budget.max_total_risk, int)
        or isinstance(budget.max_total_risk, bool) or budget.max_total_risk < 0
        or not isinstance(budget.max_observation_bytes, int)
        or isinstance(budget.max_observation_bytes, bool) or budget.max_observation_bytes < 1):
        raise RuntimeDenied("invalid impact budget")
    cases = tuple(cases)
    if len(cases) > budget.max_tests:
        raise RuntimeDenied("campaign exceeds max_tests")
    ledger, results, total = EvidenceLedger(), [], 0
    stop = None
    for case in cases:
        if now >= budget.deadline:
            stop = "deadline_exceeded"
            break
        if total + case.risk > budget.max_total_risk:
            stop = "total_risk_budget_exceeded"
            break
        try:
            result = execute_test(case, authorization, principal=principal,
                                  inventory_ids=inventory_ids, adapter=adapter, now=now)
        except ActiveTestDenied as exc:
            stop = "authorization_or_adapter_denied: " + str(exc)
            break
        size = len(json.dumps(result.observation, sort_keys=True).encode())
        if size > budget.max_observation_bytes:
            stop = "observation_size_budget_exceeded"
            break
        results.append(result)
        total += case.risk
        ledger.append(result)
    valid = ledger.verify()
    if not valid:
        raise RuntimeDenied("evidence ledger verification failed")
    status = "completed" if stop is None else "stopped"
    return RuntimeReport(status, tuple(results), total, stop, ledger.head, valid)
