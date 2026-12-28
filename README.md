# SUNRISE
## Proof-Carrying Adversarial Intelligence

SUNRISE is a research project for authorization-bound adversarial security testing in explicitly approved, bounded environments. It produces reproducible evidence and challenges defensive controls using synthetic fixtures and inert adapters.

SUNRISE is not an unrestricted intrusion tool. No unauthorized third-party targeting, persistence, real-data exfiltration, destructive payloads, stealth, or autonomous scope expansion is permitted.

### Principles
- Authorization before action: identity, exact asset scope, policy, approval, and risk budget must all pass.
- Fail closed on missing, expired, ambiguous, or conflicting authorization.
- Every test carries its hypothesis, scope, expected effects, stop conditions, and evidence plan.
- Synthetic targets and mock effects first.
- Evidence records decisions and cryptographic digests; hashes alone do not prove provenance.
- Consequential operations retain human approval gates.

### Initial status
This is the initial architecture and a minimal authorization-policy prototype. It is not a validated penetration-testing platform and has no production scanning or exploitation capability.

See docs/architecture.md, docs/safety-model.md, and docs/roadmap.md.
### Tests
Requires Python 3.11+. Run: python -m unittest discover -s tests -v

### Relationship to UMBRA
SUNRISE is the authorized adversarial challenge counterpart to NIGHTFALL defensive monitoring and enforcement. The projects remain separate and share governance and evidence principles.

PCAI is a proposed framework. Novelty and effectiveness require prior-art review, independent evaluation, and reproducible experiments.
