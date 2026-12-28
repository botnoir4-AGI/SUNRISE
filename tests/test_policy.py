import unittest
from datetime import datetime, timedelta, timezone
from sunrise.policy import TestAuthorization, authorize

class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.auth = TestAuthorization("researcher-1", ("lab-app-01",),
            ("synthetic-replay",), self.now + timedelta(hours=1), True, 3)

    def check(self, auth, principal="researcher-1", asset="lab-app-01", risk=2):
        return authorize(auth, principal=principal, asset_id=asset,
            test_class="synthetic-replay", estimated_risk=risk, now=self.now)

    def test_exact_scope_allows(self): self.assertTrue(self.check(self.auth))
    def test_unknown_asset_denied(self): self.assertFalse(self.check(self.auth, asset="other"))
    def test_wrong_principal_denied(self): self.assertFalse(self.check(self.auth, principal="other"))
    def test_expired_denied(self):
        a=TestAuthorization("researcher-1",("lab-app-01",),("synthetic-replay",),self.now,True,3)
        self.assertFalse(self.check(a))
    def test_unapproved_denied(self):
        a=TestAuthorization("researcher-1",("lab-app-01",),("synthetic-replay",),self.now+timedelta(hours=1),False,3)
        self.assertFalse(self.check(a))
    def test_risk_over_budget_denied(self): self.assertFalse(self.check(self.auth, risk=4))
    def test_missing_authorization_denied(self): self.assertFalse(self.check(None))
    def test_wildcard_scope_denied(self):
        a=TestAuthorization("researcher-1",("*",),("synthetic-replay",),self.now+timedelta(hours=1),True,3)
        self.assertFalse(self.check(a))

if __name__ == "__main__": unittest.main()
