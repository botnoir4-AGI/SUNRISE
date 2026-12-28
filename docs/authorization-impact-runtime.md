# Authorization & Impact-Control Runtime

The campaign runtime applies finite test-count, cumulative-risk, observation-size, and deadline budgets before continuing a local fixture campaign. Every test still passes through the active-test authorization gate. A denial or budget breach stops the campaign; no later case is executed. Evidence records are linked by an in-memory SHA-256 chain and verified before a report is returned.

Scope: deterministic in-memory fixtures only. The ledger is not signed or durable, the principal is an application-level string rather than a cryptographically verified RootKey identity, and no production gateway or real-target adapter is integrated. This phase does not authorize network testing or external target contact.
