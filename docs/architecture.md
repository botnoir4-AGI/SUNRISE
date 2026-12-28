# SUNRISE Architecture — PCAI

Proof-Carrying Adversarial Intelligence structures security tests so authorization and safety constraints travel with each hypothesis and proposed action.

## Components
1. Attack Hypothesis Engine: derives testable hypotheses only from declared assets and synthetic threat models.
2. Adaptive Adversarial Planner: prioritizes bounded test cases using scope, risk budgets, and stop conditions.
3. Safe Exploitation Simulator: uses mock adapters and intentionally vulnerable local fixtures; no real-world exploitation in the initial release.
4. Defense Challenge Engine: measures whether controls detect, deny, contain, and record simulated behavior.
5. Evidence and Learning Engine: stores reproducible manifests, decisions, outcomes, and integrity digests.

## Authorization predicate
AuthorizedTest = IdentityValid AND ScopeExact AND PolicyAllows AND ApprovalValid AND RiskWithinBudget.

Any false, missing, expired, or ambiguous condition denies the test. Scope changes require a new authorization decision.

## Lifecycle
propose -> validate authorization -> approve -> simulate -> observe -> verify evidence -> stop

The initial prototype implements policy validation only. It does not scan networks, exploit systems, attack credentials, persist, or transfer data.
