# Production-readiness gate

**Current decision: NOT PRODUCTION READY.** This branch adds and validates bounded security controls; it does not claim a live RootKey signer or production dispatch integration.

## Verified on the Windows NUC

- Python 3.11.9, bare-metal Windows execution.
- 59 unit/regression tests passed on the dedicated clean worktree at commit `140a4cce1d9ac1aa62b9d981f1ae208edbc43725`.
- Durable evidence ledger: append-only JSONL, Ed25519 signatures supplied through an injected signer, hash-linked records, fsync, cross-process file lock, restart verification, tamper and truncation rejection.
- Approval replay control: SQLite unique nonce store with atomic `BEGIN IMMEDIATE`, full synchronous durability, and replay rejection after reopening.
- HTTP adapter: signed approval binds principal, exact hostname, GET method, nonce, expiry, request count, response size, and total time; no credentials, no redirects, exact HTTPS origin, bounded response.
- Tests use ephemeral Ed25519 keys and mocked HTTP responses. They do not prove RootKey production identity or a real external target workflow.

## Production blockers

1. **RootKey identity and key custody:** canonical declared fingerprint is `1801d0eebe91c6ad`. The discovered public-key artifacts fingerprint to `a9f8b3a8d87db8c2` and `cfa742975f9a756c`; neither matches. The candidate PEM was not adopted. Both the candidate PEM and `umbra_prime.key` have an inherited `Authenticated Users: Modify` ACE. The canonical key file is owned by `BUILTIN\\Administrators`; the active NUC process is not elevated. No ACL change was attempted because it could disrupt the owner or active consumers. Neither file is approved for RootKey signing until identity and ACL ownership are corrected.
2. **Broker signer:** active AetharLink broker currently handles only `aetharlink.transport_probe.v1`; it has no RootKey signing operation.
3. **Dispatch integration:** the active NUC executor explicitly blocks `aetharlink.adapter.execute.v1` with `isolated_signer_broker_not_installed`. The guard module is not imported by the active executor path.
4. **IPC authorization:** the pipe is restricted to SYSTEM, Administrators, and the configured client service SID. An interactive user's access-denied result is expected and must not be bypassed; broker operations must be invoked by the approved service identity.
5. **End-to-end release test:** no production RootKey approval → broker → executor → adapter → durable evidence flow has passed on the active NUC.

## Release criteria

- Obtain and verify the authoritative RootKey public key/provider; do not substitute another key.
- Restrict private-key ACL to the owner and approved signer service; verify the service can sign a fresh challenge without exporting key material.
- Add a narrow broker operation that validates request schema, scope, expiry, nonce, and risk budget before signing; preserve one-use replay protection.
- Integrate the guard into the actual executor dispatch path before adapter execution. Keep the current fail-closed block until the broker contract is live and verified.
- Verify durable audit after process restart and reject altered, truncated, replayed, expired, or out-of-scope requests.
- Run the full bare-metal regression and end-to-end suite using the production RootKey provider before enabling active operations.

## Operational rule

Until every release criterion is verified, the adapter remains disabled for production dispatch. Unit-test success is not a production-readiness declaration.
