# Active Test Runner — Phase 1

SUNRISE executes bounded test cases against deterministic in-memory fixtures. Each run checks inventory membership, adapter and operation allowlists, principal identity, exact asset scope, approval, expiry, test class, and risk budget before invoking the adapter. It emits a SHA-256 digest over the observation.

This is active execution against a synthetic fixture, not passive detection. This adapter does not perform network I/O, port scans, exploitation, credential access, filesystem mutation, persistence, or external target interaction. A real-target adapter must be separately reviewed and must enforce exact authorization, explicit human approval, rate and impact budgets, audit records, and stop conditions.
