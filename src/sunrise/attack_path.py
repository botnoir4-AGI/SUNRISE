"""Bounded attack-path reasoning over authorized, declared lab assets only.

This module analyzes a caller-supplied graph. It performs no scanning, probing,
exploitation, network access, or target interaction.
"""
from __future__ import annotations

from dataclasses import dataclass
from .policy import TestAuthorization, authorize
from .recon import AssetRecord


class AttackPathDenied(ValueError):
    """Raised when graph input, scope, or authorization is invalid."""


@dataclass(frozen=True)
class AttackPath:
    source: str
    target: str
    asset_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    total_risk: int


_EDGE_KEYS = frozenset({"from_asset", "to_asset", "evidence_id", "risk"})


def reason_path(
    assets: tuple[AssetRecord, ...],
    edges: list[dict],
    authorization: TestAuthorization | None,
    *,
    principal: str,
    source: str,
    target: str,
    max_hops: int = 4,
) -> AttackPath:
    """Return the lowest-risk bounded path from source to target in supplied evidence."""
    if not isinstance(assets, tuple) or not assets:
        raise AttackPathDenied("authorized asset inventory is required")
    if not isinstance(edges, list) or not edges:
        raise AttackPathDenied("explicit evidence edges are required")
    if not isinstance(max_hops, int) or isinstance(max_hops, bool) or not 1 <= max_hops <= 6:
        raise AttackPathDenied("max_hops must be between 1 and 6")
    by_id = {a.asset_id: a for a in assets}
    if len(by_id) != len(assets) or source not in by_id or target not in by_id or source == target:
        raise AttackPathDenied("source and target must be distinct inventoried assets")

    normalized = []
    seen = set()
    for edge in edges:
        if not isinstance(edge, dict) or set(edge) != _EDGE_KEYS:
            raise AttackPathDenied("edge schema must contain exactly four required fields")
        a, b, evidence, risk = (edge[k] for k in ("from_asset", "to_asset", "evidence_id", "risk"))
        if not all(isinstance(x, str) and x.strip() for x in (a, b, evidence)):
            raise AttackPathDenied("edge identifiers must be non-empty strings")
        if a not in by_id or b not in by_id or a == b:
            raise AttackPathDenied("edge endpoint outside inventory or self-edge denied")
        if not isinstance(risk, int) or isinstance(risk, bool) or not 1 <= risk <= 3:
            raise AttackPathDenied("edge risk must be an integer from 1 to 3")
        if evidence in seen or (a, b) in {(x[0], x[1]) for x in normalized}:
            raise AttackPathDenied("duplicate evidence or directed edge denied")
        seen.add(evidence)
        normalized.append((a, b, evidence, risk))

    candidates = []
    def walk(node, nodes, evidence_ids, risk_total):
        if len(evidence_ids) > max_hops:
            return
        if node == target:
            candidates.append(AttackPath(source, target, tuple(nodes), tuple(evidence_ids), risk_total))
            return
        for a, b, evidence, risk in normalized:
            if a == node and b not in nodes:
                walk(b, nodes + [b], evidence_ids + [evidence], risk_total + risk)
    walk(source, [source], [], 0)
    if not candidates:
        raise AttackPathDenied("no evidence-backed path within hop limit")
    candidates.sort(key=lambda p: (p.total_risk, len(p.evidence_ids), p.evidence_ids))
    best = candidates[0]
    for asset_id in best.asset_ids:
        if not authorize(
            authorization, principal=principal, asset_id=asset_id,
            test_class="attack-path-analysis", estimated_risk=best.total_risk,
        ):
            raise AttackPathDenied("authorization denied for one or more path assets")
    return best
