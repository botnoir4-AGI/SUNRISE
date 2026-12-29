import unittest

from sunrise.github_bounty_policy import evaluate_request


class GitHubBountyPolicyTests(unittest.TestCase):
    def good(self, **overrides):
        values = dict(
            url="https://github.com/",
            method="GET",
            request_count=0,
            elapsed_since_last=10.0,
            response_limit=65536,
        )
        values.update(overrides)
        return evaluate_request(**values)

    def test_exact_selected_hosts_allowed_offline(self):
        self.assertTrue(self.good().allowed)
        self.assertTrue(self.good(url="https://api.github.com/").allowed)

    def test_other_domains_and_subdomains_denied(self):
        for url in (
            "https://gist.github.com/",
            "https://blog.github.com/",
            "https://github.com.evil.invalid/",
            "https://githubassets.com/",
            "https://npmjs.org/",
        ):
            with self.subTest(url=url):
                self.assertEqual(self.good(url=url).reason, "host_not_in_exact_campaign_scope")

    def test_non_https_and_credentials_in_url_denied(self):
        self.assertFalse(self.good(url="http://github.com/").allowed)
        self.assertFalse(self.good(url="https://user:pass@github.com/").allowed)

    def test_only_get_allowed(self):
        self.assertEqual(self.good(method="POST").reason, "method_not_allowed")
        self.assertEqual(self.good(method="HEAD").reason, "method_not_allowed")

    def test_volume_and_rate_limits_enforced(self):
        self.assertEqual(self.good(request_count=3).reason, "campaign_request_budget_exhausted")
        self.assertEqual(self.good(elapsed_since_last=9.99).reason, "minimum_request_interval_not_met")

    def test_response_budget_enforced(self):
        self.assertEqual(self.good(response_limit=262145).reason, "response_budget_exceeded")
        self.assertEqual(self.good(response_limit=0).reason, "response_budget_exceeded")

    def test_sensitive_or_stateful_behaviour_denied(self):
        self.assertEqual(self.good(has_credentials=True).reason, "credentials_not_permitted_by_default")
        self.assertEqual(self.good(follows_redirects=True).reason, "redirect_following_prohibited")
        self.assertEqual(self.good(accesses_other_user_data=True).reason, "other_user_data_prohibited")
        self.assertEqual(self.good(state_changing=True).reason, "state_change_prohibited")
        self.assertEqual(self.good(scanner_mode=True).reason, "large_scale_scanner_mode_prohibited")

    def test_noncanonical_url_denied(self):
        self.assertEqual(self.good(url="https://github.com:444/").reason, "noncanonical_url")
        self.assertEqual(self.good(url="https://github.com/#fragment").reason, "noncanonical_url")

    def test_malformed_url_never_raises(self):
        for url in ("https://github.com:bad/", "https://[invalid]/", "https://github.com:99999/"):
            with self.subTest(url=url):
                self.assertEqual(self.good(url=url).reason, "malformed_url")

    def test_invalid_budgets_fail_closed(self):
        self.assertEqual(self.good(request_count=-1).reason, "invalid_request_count")
        self.assertEqual(self.good(request_count=1.5).reason, "invalid_request_count")
        self.assertEqual(self.good(elapsed_since_last=float("nan")).reason, "minimum_request_interval_not_met")
        self.assertEqual(self.good(response_limit=1.5).reason, "response_budget_exceeded")


if __name__ == "__main__":
    unittest.main()
