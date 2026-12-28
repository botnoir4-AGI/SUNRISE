"""Authorization-bound, manifest-only asset reconnaissance.

This module inventories declared local fixtures. It performs no network requests,
port scans, service probes, credential access, or target interaction.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

from .policy import TestAuthorization, authorize


class ReconDenied(ValueError):
    """Raised when a manifest is malformed or outside the approved scope."""


@dataclass(frozen=True)
class AssetRecord:
    asset_id: str
    kind: str
    locator: str
    environment: str


@dataclass(frozen=True)
class ReconReport:
    manifest_sha256: str
    assets: tuple[AssetRecord, ...]


_ALLOWED_KINDS = frozenset({"web_fixture", "api_fixture", "host_fixture", "container_fixture"})
_ALLOWED_LOCATOR_PREFIXES = ("local://", "fixture://")
_ROOT_KEYS = frozenset({"schema_version", "assets"})
_ASSET_KEYS = frozenset({"asset_id", "kind", "locator", "environment"})


def inventory_manifest(
    manifest: dict[str, Any],
    authorization: TestAuthorization | None,
    *,
    principal: str,
) -> ReconReport:
    """Create a deterministic inventory from an explicitly supplied JSON manifest."""
    if not isinstance(manifest, dict) or set(manifest) != _ROOT_KEYS:
        raise ReconDenied("manifest schema must contain exactly schema_version and assets")
    if manifest["schema_version"] != 1:
        raise ReconDenied("unsupported manifest schema_version")
    assets = manifest["assets"]
    if not isinstance(assets, list) or not assets:
        raise ReconDenied("assets must be a non-empty list")

    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    records: list[AssetRecord] = []
    seen: set[str] = set()

    for item in assets:
        if not isinstance(item, dict) or set(item) != _ASSET_KEYS:
            raise ReconDenied("each asset must contain exactly asset_id, kind, locator, environment")
        asset_id, kind = item["asset_id"], item["kind"]
        locator, environment = item["locator"], item["environment"]
        if not all(isinstance(x, str) and x.strip() for x in (asset_id, kind, locator, environment)):
            raise ReconDenied("asset fields must be non-empty strings")
        if asset_id in seen or asset_id == "*" or "*" in asset_id:
            raise ReconDenied("duplicate or wildcard asset_id denied")
        if kind not in _ALLOWED_KINDS:
            raise ReconDenied(f"unsupported asset kind: {kind}")
        if not locator.startswith(_ALLOWED_LOCATOR_PREFIXES):
            raise ReconDenied("only local:// and fixture:// locators are accepted")
        if not authorize(
            authorization,
            principal=principal,
            asset_id=asset_id,
            test_class="asset-inventory",
            estimated_risk=1,
        ):
            raise ReconDenied(f"authorization denied for asset: {asset_id}")
        seen.add(asset_id)
        records.append(AssetRecord(asset_id, kind, locator, environment))

    return ReconReport(digest, tuple(records))
