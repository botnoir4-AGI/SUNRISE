from dataclasses import dataclass
from datetime import datetime, timezone

@dataclass(frozen=True)
class TestAuthorization:
    principal: str
    asset_ids: tuple[str, ...]
    test_classes: tuple[str, ...]
    expires_at: datetime
    approved: bool
    risk_budget: int

def authorize(auth: TestAuthorization | None, *, principal: str, asset_id: str,
              test_class: str, estimated_risk: int, now: datetime | None = None) -> bool:
    if auth is None:
        return False
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or auth.expires_at.tzinfo is None:
        return False
    if not auth.approved or not auth.principal or auth.principal != principal:
        return False
    if not auth.asset_ids or "*" in auth.asset_ids or asset_id not in auth.asset_ids:
        return False
    if not auth.test_classes or test_class not in auth.test_classes:
        return False
    if now >= auth.expires_at or estimated_risk < 0 or estimated_risk > auth.risk_budget:
        return False
    return True
