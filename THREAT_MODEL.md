# Scopr Threat Model

## Protects against
- Prompt-injected or compromised agents attempting actions outside granted scopes
- Stolen/replayed tokens after revocation (token_version invalidation)
- One agent minting tokens for another (per-agent credentials)
- Silent misuse: every issue/deny/revoke is audit-logged as JSON telemetry

## Does not protect against
- A compromised Scopr server or leaked admin key (protect SCOPR_ADMIN_KEY)
- Malicious actions inside a legitimately granted scope (grant least privilege)
- Host/OS compromise of the machine running Scopr
- Social engineering of the operator who grants scopes

## Assumptions
Operators grant narrow scopes, keep admin/agent secrets in environment
variables, run Scopr on a trusted host, and monitor Tripwr alerts.

## Known residuals (marathon 2, 2027-01-01)
- Intent classification is a heuristic over declared text: typo'd,
  base64/ROT13 or novel-synonym write intents can still read as benign.
  It downgrades/upgrades claim mode; it is not proof of intent.
- Proof-of-possession binds method/path/jti/timestamp/nonce, not the
  request body or query string; a captured proof cannot be replayed
  (nonce), but first use could be redirected to a different body/query
  on the same path within its 60s window by a network attacker.
- Plain-HTTP SDK base URLs to non-loopback hosts send secrets in
  cleartext; use HTTPS (or loopback) outside a trusted network.
- Audit-log and contract/verdict tables grow without built-in
  retention; terminal claims are purged after 90 days. Operators
  should rotate/archive the SQLite DB and stdout audit stream.
- `.env` in the working directory can set security toggles
  (SCOPR_ALLOW_PRIVATE_PROBES, SCOPR_RATE_LIMIT_ENABLED); run the
  server from a trusted directory.

## Known residuals (load/recovery marathon, 2027-01-01)
- Rate-limit counters are per-process and reset on restart; a
  restart loop (or many workers) multiplies effective limits.
  Claims, contracts, revocations, token versions and PoP nonces do
  persist in SQLite across restarts.
- Wall-clock steps still move claim/contract/token expiry (they are
  wall-clock deadlines by design); only the rate limiter is
  monotonic. A large forward step mass-expires, backwards extends.
- Audit stdout is a synchronous print: a log consumer that stops
  reading (full pipe, not closed) can block request workers.
  BrokenPipe/closed stdout is swallowed; keep the consumer draining
  or set SCOPR_AUDIT_STDOUT=false. Under DB lock contention the
  audit DB copy is best-effort (250ms), so receipts may miss events
  that exist in the stdout stream.
- Slow-drip request bodies/headers have no application-level
  timeout (uvicorn defaults apply); put a reverse proxy with
  timeouts in front for hostile networks.
- SDK execute_action retries once on 401 with a fresh token; if a
  non-Scopr endpoint executed the action and still returned 401,
  the retry duplicates it. Scopr's own guard rejects before the
  handler, so its endpoints are safe.
- McpGuard.authorize is synchronous HTTP; in an async MCP server it
  blocks the event loop for its duration (run it in an executor).
- A corrupt database at startup refuses to start (fail closed);
  recovery is restore-from-backup, there is no auto-repair.

## Known residuals (adversarial round 9, 2027-01-02)
- Revoke is idempotent for an already-revoked agent (no second
  token_version bump), but without an Idempotency-Key a delayed
  duplicate revoke arriving after reactivation is indistinguishable
  from fresh admin intent and still revokes.
- ~ home-relative and Windows 8.3 short-name (NAME~1) claims are
  rejected (400 claim_unresolvable) rather than resolved: neither
  can be matched generically against another agent's expanded claim.
  Claim the expanded path.
- Reserved agent_ids (admin/unknown/scopr/system/tripwr/witnesr)
  cannot be registered, so system audit actors never collide with a
  real agent's receipt. A pre-round-9 database that already contains
  such an agent keeps the old attribution confusion until renamed.
- Repo alias canonicalisation over-conflicts across hosts by design:
  github.com/o/r/path and gitlab.com/o/r/path are the same claim.
