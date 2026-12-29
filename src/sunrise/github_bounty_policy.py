"""Offline GitHub bounty policy gate. This module performs no network I/O."""
from __future__ import annotations

import math
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def evaluate_request(*, url: str, method: str, request_count: int,
                     elapsed_since_last: float, response_limit: int,
                     has_credentials: bool = False, follows_redirects: bool = False,
                     accesses_other_user_data: bool = False,
                     state_changing: bool = False, scanner_mode: bool = False) -> Decision:
    """Evaluate a proposed request against the narrow Campaign 002 envelope.

    This is a pure policy function: it never resolves DNS or sends a request.
    """
    if not isinstance(url, str) or not url or len(url) > 2048:
        return Decision(False, "malformed_url")
    if any(ord(char) < 33 for char in url):
        return Decision(False, "malformed_url")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
        username, password = parsed.username, parsed.password
    except ValueError:
        return Decision(False, "malformed_url")
    if parsed.scheme != "https" or not host or username is not None or password is not None:
        return Decision(False, "https_absolute_url_required")
    if host not in {"github.com", "api.github.com"}:
        return Decision(False, "host_not_in_exact_campaign_scope")
    if method != "GET":
        return Decision(False, "method_not_allowed")
    if type(request_count) is not int or request_count < 0:
        return Decision(False, "invalid_request_count")
    if request_count >= 3:
        return Decision(False, "campaign_request_budget_exhausted")
    if (not isinstance(elapsed_since_last, (int, float))
            or not math.isfinite(elapsed_since_last) or elapsed_since_last < 10):
        return Decision(False, "minimum_request_interval_not_met")
    if type(response_limit) is not int or response_limit < 1 or response_limit > 262144:
        return Decision(False, "response_budget_exceeded")
    if has_credentials:
        return Decision(False, "credentials_not_permitted_by_default")
    if follows_redirects:
        return Decision(False, "redirect_following_prohibited")
    if accesses_other_user_data:
        return Decision(False, "other_user_data_prohibited")
    if state_changing:
        return Decision(False, "state_change_prohibited")
    if scanner_mode:
        return Decision(False, "large_scale_scanner_mode_prohibited")
    if port not in (None, 443) or parsed.fragment:
        return Decision(False, "noncanonical_url")
    return Decision(True, "within_offline_campaign_envelope")
