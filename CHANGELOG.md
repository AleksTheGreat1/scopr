# Changelog

## Suite v4.8 — 2027-01-02

Adversarial round 9: 44 new attacks, 23 vulnerabilities fixed
(Tripwr burst-and-silence, encoded claim bypass, contract budget).
Replay extended to 17,241 sessions. 483->564 tests.

## Unreleased — adversarial round 9, 2027-01-02

Local, awaiting approval, not published. Probe: 20 attacks, 10 VULN
-> 19 PASS + 1 documented residual. Percent-encoded Cf/fullwidth
resource spellings now normalise to a fixed point (decode + NFKC +
Cf-strip iterated); alias spellings canonicalise onto repo:/file:
(https://github.com|gitlab.com/o/r/path, gh:o/r/path, drive-letter
and UNC paths), while ~ home-relative and 8.3 short-name claims are
rejected 400 claim_unresolvable (unresolvable generically; claim the
expanded path). Reserved agent_ids (admin/unknown/scopr/system/
tripwr/witnesr, any case) are rejected so unauthenticated audit
events can never land in a real agent's receipt. JWT claim types are
exact (exp/iat numeric, aud exactly the string, owner str, empty
contract_id malformed, non-dict cnf 401 not 500). Duplicate
credential headers rejected 400; /docs, /redoc and /openapi.json no
longer served; non-UTF-8 bodies (UTF-16/32, BOM, charset-labelled)
rejected 422 so duplicate-key checks cannot be bypassed; JSON depth
bounded at 100 (422, was 500 at depth 2000). Contract budget is spent
only after the endpoint scope check passes (scope-denied actions are
free; /oauth/verify spending budget is unchanged documented
semantics). Revoke is idempotent (token_version bumps only on
active->revoked; residual: a delayed duplicate after reactivation is
indistinguishable from fresh intent without an Idempotency-Key) and
same-agent claim retries return the existing claim_id. 205 -> 257
tests. One existing test updated: depth-200 receipt body now 422 at
the middleware depth bound instead of 200/valid:false from the
handler (still never 500).

## Suite v4.7 — 2027-01-02

Witnesr key rotation + external tip anchoring (rollback detection),
Tripwr Witnesr chain-break signals, framing-safe. 431->483 tests.

## Suite v4.6 — 2027-01-02

FP calibration 0.63%->0.045%, low-and-slow colluding detection,
claim expiry index (latency tail), critical PoP small-order forgery
closed, auto-seal idempotency. 399->431 tests.

## Suite v4.5 — 2027-01-02

Scopr->Witnesr auto-sealing: verdicts, receipts and conflict stops
seal automatically when configured, durable retry queue, idempotent,
failure never breaks verdicts. Quickstart proves the loop.

## Unreleased — Witnesr auto-sealing, 2027-01-02

Local, awaiting approval, not published. Optional
SCOPR_WITNESR_DB + SCOPR_WITNESR_PRIVATE_KEY (Ed25519) /
SCOPR_WITNESR_KEY (HMAC >=32, key-separated): every verdict, issued
receipt, and claim conflict stop auto-seals into Witnesr via a
durable queue in Scopr's DB (idempotency keys, background retry with
backoff, digest-reference fallback for oversize/rejected payloads).
Off by default with no Witnesr import; configured-but-broken refuses
startup; runtime ledger failure queues and reports pending/failed
(witnesr_seal response field, X-Witnesr-Seal receipt header, /health,
GET /admin/witnesr-seal/status, POST /admin/witnesr-seal/flush)
without ever breaking the verdict path. Quickstart now demonstrates
auto-sealing instead of manual appends. SDK seal status/flush helpers.

## Suite v4.4 — 2027-01-01

1-hour adversarial marathon: gerund intent, claim/revoke race,
probe-spec disclosure, framing variants, syslog formats, Witnesr
duplicate-key VALID, missing-DB VALID, quickstart env/port race.
221->389 tests.

## Unreleased — load/recovery marathon (Scopr + integration), 2027-01-01

Local fixes awaiting approval, not published. Rate limiter runs on
the monotonic clock (a backwards wall-clock step silently disabled
it) and full-table prune/victim scans are bounded; audit stdout
BrokenPipe no longer 500s committed work and audit DB inserts use a
250ms busy timeout (a held write lock stalled every request 5s);
DB lock/corruption is a 503 + Retry-After, not a bare 500; corrupt
numeric rows (TEXT expiry/budget, far-future claim expiry, corrupt
PoP key) fail closed instead of 500/block-forever; done-claims are
globally concurrency-bounded (retryable 429 before reserving a
verdict slot), check count re-capped at probe time, stale PENDING
verdict reservations from crashes are reaped instead of bricking
the contract; conflict lists capped with totals; revoked agents
cannot accumulate contracts/scopes; huge query strings rejected
pre-auth and large receipt bodies no longer parsed pre-auth; health
is async so it cannot queue behind probe threads. SDK: timeout/PoP
key misuse rejected at construction, expiry-aware token cache
(protect/MCP no longer mint per call), bounded 429 retry only where
429 provably means not-applied, claims() release failure no longer
masks the work error, claim_done timeout override. MCP guard:
async handlers, scope-map validation. CLI: corrupt DB/weak keys
refuse cleanly, no traceback. Tests 148 -> 182.

## Unreleased — adversarial marathon 2 (Scopr only), 2027-01-01

Local fixes awaiting approval, not published. Gerund/noun write-verb
forms (deleting/removal/migration) no longer hide in read claims;
duplicate JSON/query keys rejected; NaN/Inf contract limits rejected
(were created-then-500); corrupt contract rows fail closed (substring
scopes, 500s); done-claim no longer echoes the probe spec (path/
contains) to the agent, probes run concurrently, slow DNS is bounded
by the probe deadline, port-0 probes rejected, agent revoked
mid-probe no longer completes the contract; claim-vs-revoke race
closed (BEGIN IMMEDIATE); weak/shared audit signing key refuses
startup; rate-table full-scan CPU amplifier removed; SDK token cache
keyed by contract, base_url validated; CLI config errors are clean.
Tests 107 -> 141.

## Suite v4.3 — 2027-01-01

20-minute adversarial marathon: Witnesr total-forgery (zero key)
closed, pack v3 signed digest; Scopr intent/path canonicalisation,
body cap, rate-limiter fail-open, SDK redirect secret leak, weak-key
startup refusal; Tripwr out-of-order evasion, identity normalisation,
stale-event revoke. 141->221 tests.

## Suite v4.2 — 2027-01-01

Full-suite adversarial test (round 8): framing variants closed
(stolen/obsolete token, historic-log replay), Witnesr pack metadata
signed, idempotency collision, conflict-response redaction, claim
squat cap. 24 attacks, 19 vulnerabilities, 24/24 repelled.
Replay extended: 15,406 edit sessions, 98.39% granted, 62 stops.
141 tests across suite.

## Suite v4.1 — 2027-01-01

Adversarial round 7: unauthenticated victim framing/lockout fixed
(per-agent limits charge only after secret proven; unauthenticated
denials never auto-revoke), receipt evidence burial, probe SSRF/
slow-trickle, log-poisoning and config-boolean fixes. 22 attacks,
18 vulnerabilities reproduced, 22/22 repelled.

## Suite v4.0 — 2027-01-01

Rate limiting (per-agent/per-IP, strict auth-failure bucket, 429 with one
audit event per window), PoP nonces moved to SQLite (multi-process replay
protection), HTTP probes pinned to the validated IP (DNS-rebinding TOCTOU
closed, TLS SNI/cert against hostname), signed audit stream
(SCOPR_AUDIT_SIGNING_KEY), dependency upper bounds. 64 tests.

## v0.3.14 — 2026-12-31

Final update of 2026. Adversarial round 6: 35 new attacks + 4,300 fuzz
inputs, 16 vulnerabilities reproduced pre-fix, 35/35 repelled post-fix,
0 server 500s. Write-synonym/leetspeak/spaced-letter read-claim bypasses,
Cyrillic/Greek homoglyph and slash-variant claim spellings, traversal
collapse ordering gap, and done-claim cap race (atomic PENDING verdict
reservation) fixed. 54 tests. Load ~170 claims/s. Real-data replay
headline unchanged: 13,358 sessions, 98.3% granted, 56 cross-owner
stops, 176 duplicates.

## v0.3.13 — 2026-12-31

24 new attacks, 20 reproduced pre-fix, 24/24 repelled post-fix:
owner-wide/empty claims, fullwidth/query/fragment/ADS claim spellings,
read-mode hiding a delete intent, contract opt-out plain tokens,
done-claim probe spam cap, HTTP probe redirect SSRF, receipt
cross-job contamination and signature-scheme tamper, unnormalised
claim listing, probe-spec validation, oversized inputs, done-claim vs
revoke race, concurrent agent creation 500s, SDK endpoint host
confusion, PoP nonce race. Health version now matches package version.
Breaking: `repo:name` claims are root claims (exclusive only); agents
under an active contract must mint with `contract_id`; probes no
longer follow redirects.

## v0.3.12 — 2026-12-31

Adversarial rounds 3-4 hardening: claim-spelling normalisation,
read-intent spoof, duplicate evasion, revoked contract/agent abuse,
atomic contract budget, probe SSRF blocking, claim flooding cap,
MCP guard fail-closed, SDK path quoting. Validated on 13,358 real
agent edit sessions. 45 tests passing.

## v0.3.11 — 2026-12-31

Adversarial round 2: trailing-whitespace resource bypass fixed.
Race, heartbeat/release ownership, contract budget, TTL abuse and
probe-injection attacks all repelled (11/11). 45 tests passing.

## v0.3.10 — 2026-12-31

Load-test fixes: claim lookup indexed + prefix-filtered in SQL,
SQLite WAL mode. Claims throughput 6/s → 170/s (TestClient, 50 agents).
Adversarial self-test (20 attacks): fixed path-traversal claim bypass
(../, //, ./ spellings), LIKE-wildcard matching, oversized-input 500.
45 tests passing.

## v0.3.9 — 2026-12-31

Suite v3 alignment: claim_warning and claim_too_broad now audit-logged
so Tripwr v0.3.0 can detect them. 45 tests passing.

## v0.3.8 — 2026-12-30

Precision fixes from the v0.3.7 re-replay:

- Same owner + different intent on same file: granted with
  `proceed_with_warning` instead of stop-and-ask.
- Repo-root claims rejected (`claim_too_broad`) unless exclusive;
  claim the files you will touch.
- SDK: `heartbeat_claim()` and `with client.claims(...)` context
  manager (claim, work, release in two lines).
- 45 tests passing.

## v0.3.7 — 2026-12-30

Real-data fixes from replaying 250,000 real agent sessions
(AgentLogs, CC BY 4.0):

- Path-level claims: `repo:x/pom.xml` and `repo:x/README.md` no
  longer block each other; parent/child paths still conflict.
- Duplicate-session verdict: same owner + same intent + overlapping
  claim returns `duplicate_session` instead of stop-and-ask.
- Review/inspect intents default to read claims.
- Claim heartbeat (`POST /claims/{id}/heartbeat`): no heartbeat,
  claim lapses — crashed agents cannot hold resources forever.
- `github_pr` done-verification probe: done means the PR merged.
- 44 tests passing.

## v0.3.6 — 2026-12-29

Agent Referee step 5: signed verdict receipt.

- `GET /contracts/{id}/receipt`: one document proving what was
  approved, claimed, spent, blocked and verified, HMAC-SHA256 signed.
- `POST /receipts/verify`: tamper detection for issued receipts.
- 39 tests passing.

## v0.3.5 — 2026-12-29

Agent Referee step 3: done-claim verification.

- `POST /contracts/{id}/done-claim`: agent claims done; referee runs
  admin-registered probes (file_exists, file_contains, http_status)
  against reality and stamps VERIFIED / PARTIAL / FALSE.
- Agent cannot choose its own exam: checks live in contract limits,
  set by admin at creation. Probe failure never counts as a pass.
- VERIFIED completes the contract; false claims audit-logged.
- SDK: `claim_done()`. 38 tests passing.

## v0.3.4 — 2026-12-29

Agent Referee step 2: task contracts.

- `POST /contracts` (admin): approved job = intent + scopes + limits +
  action budget + expiry; SHA-256 contract hash embedded in tokens.
- Minting under a contract denies scopes outside it; each verified use
  spends one action; exhausted/expired/revoked contract stops the agent
  even with an unexpired token.
- `POST /contracts/{id}/revoke` kills one job, not the whole agent.
- SDK: `create_contract()`, `get_token(..., contract_id=...)`.
- 37 tests passing.

## v0.3.3 — 2026-12-29

Agent Referee step 1: resource claims + conflict detection.

- `POST /claims`: an agent claims a resource with a declared intent
  (read/write/exclusive, TTL expiry) using its own secret.
- Conflicting claim by another agent → 409 `stop_and_ask` verdict
  naming the holder, audit-logged as `claim_conflict` for Tripwr.
- Readers can share; exclusive blocks everyone; claims expire so a
  crashed agent cannot hold a resource forever.
- `POST /claims/{id}/release`, `GET /claims?resource=` (admin view).
- SDK: `claim_resource()` / `release_claim()`.
- 35 tests passing.

## v0.3.2 — 2026-12-29

Proof-of-possession tokens: a stolen token alone is now useless.

- Agents can register an Ed25519 public key at provisioning
  (`pop_public_key`) or later via `POST /agents/{agent_id}/pop-key`
  (admin only; registration increments token_version, killing old
  bearer tokens).
- Tokens for key-bound agents carry a `cnf` claim; verification requires
  a fresh signature over method/path/token-id/timestamp/nonce
  (60-second window, nonce replay rejected, denials audit-logged with
  `pop_*` reasons).
- SDK: `generate_pop_keypair()`, `ScoprClient(pop_private_key=...)`
  signs automatically; `register_pop_key()` admin helper.
- Agents without a registered key keep the previous bearer flow.
- 32 tests passing (3 new PoP tests).

## v0.3.1 — 2026-12-28

Small operability update, preparing for the Tripwr closed loop.

- `GET /health` liveness probe returning service name and version.
- `GET /agents/{agent_id}` (admin only): agent status, token version, and
  granted scopes, so operators and companion tooling can check whether an
  agent is active or revoked without touching the database. Never returns
  secret material.
- SDK helpers: `health()` and `get_agent_status(admin_key, agent_id)`.

## v0.3.0 — 2026-12-28

### Security
- **Per-agent credentials.** Each agent is issued its own client secret at
  provisioning, shown once and stored only as a SHA-256 hash. Token minting
  (`POST /oauth/token`) now requires that agent's secret via the
  `X-Agent-Secret` header. The global admin key can no longer mint tokens —
  it is reserved for provisioning, scope grants, secret rotation, and
  revocation. A compromised agent process can only ever authenticate as
  itself, within its own granted scopes.
- **Secret rotation** (`POST /agents/{id}/rotate-secret`): issues a new
  secret and increments `token_version`, so the old secret and every
  outstanding token stop working immediately.
- **Reactivation endpoint** (`POST /agents/{id}/reactivate`): returns a
  revoked agent to active status while pre-revocation tokens stay invalid.
- **Structured JSON audit telemetry.** Every security decision — including
  denials — is emitted as a JSON line to stdout (SIEM-ready) and stored in
  SQLite with event ID, ISO-8601 timestamp, agent, scope, outcome, and
  structured details. Secrets and tokens are never logged. Set
  `SCOPR_AUDIT_STDOUT=false` to silence stdout.
- Existing databases are migrated in place on startup (new columns added);
  agents provisioned before v0.3.0 need a secret rotation before they can
  mint tokens again.

### Added
- Prompt-injection honeypot demo (`examples/prompt_injection_honeypot.py`):
  a read-only CRM agent follows an injected instruction to delete records,
  Scopr blocks the out-of-scope call before the tool runs, and a live
  revocation cuts off even its legitimate access.
- SDK admin helpers (`provision_agent`, `rotate_secret`, `reactivate_agent`,
  `revoke_agent`) that take the admin key explicitly and never store it.
- 5 new tests (23 total): wrong-secret, cross-agent secret theft,
  admin-key-cannot-mint, secret rotation, reactivation, and structured
  audit events.

### Changed (breaking)
- SDK: `ScoprClient(agent_secret=...)` replaces `admin_key=...` for token
  minting. Demo scripts now read `SCOPR_AGENT_SECRET` from the environment.

## v0.2.1 — 2026-12-28

- Fixed schema drift: `schema.sql` now mirrors the real database and the
  quickstart no longer requires manual DB initialisation.
- Added admin-gated agent provisioning (`POST /agents`,
  `POST /agents/{id}/scopes`).
- SDK decorator asserts the verified token matches the exact agent/scope;
  `scope` and `owner` are required JWT claims.
- Fixed `.env.example` (`SCOPR_JWT_SECRET`), demo scripts pass credentials
  from the environment, added MIT `LICENSE`.

## v0.2.0

- Dual-key separation (JWT signing vs admin), `hmac.compare_digest` admin
  checks, strict JWT claim validation, token lifetimes capped at 1–60
  minutes, token versioning so revoked agents' tokens cannot be
  resurrected, SDK runtime guard decorator with auth-context injection,
  and a 13-test adversarial pytest suite.
