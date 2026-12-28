# Safety and Authorization Model

Every future test manifest must identify the accountable principal, exact authorized asset IDs, permitted test classes, start and expiry, impact budget, permitted synthetic data and effect adapters, stop conditions, and approval reference.

Deny by default if identity is unknown, scope is absent or wildcarded, authorization is expired, method is outside the declared class, approval is missing, or a stop condition has fired.

Non-goals: unauthorized access, third-party targeting, persistence, real-data exfiltration, destructive payloads, stealth intended to defeat oversight, or autonomous scope expansion.

Evidence should record manifest digest, policy decision, test case ID, timestamps, adapter identity, outcome, and evidence digests. A digest supports integrity checking, not proof of authorship or trusted provenance.
