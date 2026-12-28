# Attack Path Reasoner

The reasoner ranks paths only within a caller-supplied inventory of authorized
lab fixtures and explicit evidence edges. It selects the lowest-risk path with
deterministic tie-breaking and enforces the authorization principal, exact asset
scope, test class, expiry, and risk budget for every asset on the selected path.

It does not discover assets, connect to targets, exploit vulnerabilities, evade
controls, or execute actions. Results are hypotheses for a separately approved
validation stage, not proof that a vulnerability exists.
