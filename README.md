# Scopr 🎯

[![tests](https://github.com/markovskisystems/scopr/actions/workflows/tests.yml/badge.svg)](https://github.com/markovskisystems/scopr/actions/workflows/tests.yml)

> **The authority & claims layer of the Agent Referee** ([Markovski Systems](https://github.com/markovskisystems)) — scoped authorization, resource claims, and runtime permission guard for autonomous AI agents.

Agents sharing real systems fight over resources, hold broader credentials
than their task needs, and claim work is done when it silently failed. Scopr
is the referee's rulebook: agents claim resources with a declared intent
(conflicting claim → stop-and-ask verdict), and every action needs a scoped,
short-lived, proof-of-possession token.

When you give an AI agent access to your system tools — GitHub, a database, a server — handing it a permanent API key is a serious security risk. Scopr acts as an intermediary authorization layer: it issues time-boxed, scope-limited JWTs to agents and forces them to re-authenticate before executing sensitive actions, giving you an instant kill-switch if an agent goes rogue.

> **Status: Suite v4.6 — Active development.** Per-agent credentials, scoped token minting, token versioning, instant revocation, and structured JSON audit logging are implemented and covered by tests, but Scopr has not yet had independent security review. See "Security Limitations & Known Assumptions" below before using this with anything sensitive.

---

## Key Features

* **🔐 Scoped Authorization** — Agents only get access to the specific tools they need, e.g. `github:repo:write`, instead of a full-access credential.
* **⏱️ Time-Boxed Tokens** — JWT access tokens expire automatically (default 15 minutes, max 60 minutes).
* **⚡ Instant Kill-Switch** — Revoking an agent invalidates its access on the very next action, even for tokens already issued — and token versioning ensures a reactivated agent can't resurrect old, pre-revocation tokens.
* **📋 Structured JSON Audit Telemetry** — Every security decision, denials included, is emitted as a JSON line to stdout (SIEM-ready) and stored in SQLite with event ID, timestamp, agent, scope, and outcome.
* **🪪 Per-Agent Credentials** — Each agent gets its own secret at provisioning (shown once, stored only as a hash). Minting requires that agent's secret, so a compromised agent can only ever authenticate as itself. The global admin key is reserved for provisioning, rotation, and revocation — it cannot mint tokens.
* **💻 Zero Vendor Lock-In** — Fully local and self-hosted via FastAPI; no external service dependency.

---

## Architecture

```text
┌─────────────────┐
│    AI Agent     │
└────────┬────────┘
         │
         │ Scoped Token
         ▼
┌─────────────────┐
│     Scopr       │
│                 │
│ • Identity      │
│ • Permissions   │
│ • Revocation    │
│ • Audit Logs    │
└────────┬────────┘
         │
         │ Authorized Action
         ▼
┌─────────────────┐
│   Agent Tool    │
│ / API / Service │
└─────────────────┘
```

---

## Quickstart

**Five-minute tour (no keys, no config):** install Scopr + Witnesr from
GitHub and run the self-contained referee demo — two agents, a granted
claim, a 409 `stop_and_ask` turf-war stop, a probe-verified done-claim,
and a Witnesr evidence pack verified with the public key only:

```bash
pip install git+https://github.com/markovskisystems/scopr.git \
            git+https://github.com/markovskisystems/witnesr.git
scopr quickstart
```

See [QUICKSTART.md](QUICKSTART.md). Not on PyPI yet — that needs a PyPI
account and a release step, planned as a future step; install from
GitHub for now. Tripwr (detection layer, optional):
`pip install git+https://github.com/markovskisystems/tripwr.git`.

### 1. Install

```bash
pip install git+https://github.com/markovskisystems/scopr.git
# or, for development:
git clone https://github.com/markovskisystems/scopr.git
cd scopr
pip install -e .
```

### 2. Set Your Security Keys

Scopr requires two distinct server keys: one for signing JWTs, and one admin key for provisioning, rotation, and revocation. Agents authenticate with their own per-agent secret, issued in step 4. Set them in your environment, or in a `.env` file in the root directory:

```bash
export SCOPR_JWT_SECRET="your_super_secure_jwt_signing_key_here"
export SCOPR_ADMIN_KEY="your_admin_endpoint_password_here"
```

### 3. Start the Server

The SQLite database and its tables are created automatically on startup — no manual database setup is needed.

```bash
scopr --host 127.0.0.1 --port 8000 --db ./scopr.db
# equivalent: uvicorn scopr.server.main:app --port 8000
```

No interactive API docs are served (`/docs`, `/redoc` and
`/openapi.json` are disabled — a security referee does not publish
its schema unauthenticated). This README is the API reference;
`GET /health` is the liveness probe.

### 4. Provision an Agent

Register an agent and the scopes it is allowed to request (admin key required):

```bash
curl -X POST http://127.0.0.1:8000/agents \
  -H "X-Admin-Key: your_admin_endpoint_password_here" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "agent_123", "owner_id": "owner_1", "scopes": ["github:repo:write"]}'
```

The response contains the agent's `client_secret`, shown **once** — only its hash is stored. Save it in the agent's environment:

```bash
export SCOPR_AGENT_SECRET="the_client_secret_from_the_response"
```

Grant an additional scope later with:

```bash
curl -X POST http://127.0.0.1:8000/agents/agent_123/scopes \
  -H "X-Admin-Key: your_admin_endpoint_password_here" \
  -H "Content-Type: application/json" \
  -d '{"scope": "github:repo:read"}'
```

---

## Usage

### Python SDK & Decorators

Scopr is designed to make protecting an agent tool as simple as adding a decorator or a single call. The decorator acts as a genuine runtime authorization boundary — it verifies the agent's token and injects the verified authorization context into the protected call, rather than just checking a token exists.

```python
import os
from scopr.sdk.scopr_sdk import ScoprClient

# Initialize the client with the agent's own secret (issued at provisioning).
# The SDK never holds the global admin key.
scopr = ScoprClient(agent_secret=os.getenv("SCOPR_AGENT_SECRET"))

AGENT_ID = "agent_123"
REQUIRED_SCOPE = "github:repo:write"

# The SDK automatically handles token fetching, caching, and 401 retries
result = scopr.execute_action(
    agent_id=AGENT_ID,
    scope=REQUIRED_SCOPE,
    endpoint="/resource/github/commit",
    payload={"commit_message": "Fixed bug in core engine"}
)

print(result)
```

Or protect a tool function directly with the decorator:

```python
@scopr.protect(agent_id="agent_123", scope="github:repo:write")
def push_code_to_github(commit_message: str):
    print(f"Pushing commit -> {commit_message}")
    return {"status": "success"}

push_code_to_github("Fix critical security bug")
```

---

## Example Permission Scopes

```text
github:repo:read
github:repo:write
github:repo:delete

database:read
database:write

calendar:read
calendar:write

email:read
email:send
```

The goal is to give an agent **only the permissions it actually needs**, rather than exposing an entire account or service.

---

## Agent Revocation

Agents can be revoked immediately when access needs to be terminated, via the admin-gated API:

```bash
curl -X POST http://127.0.0.1:8000/agents/agent_123/revoke \
  -H "X-Admin-Key: your_admin_endpoint_password_here"
```

Once revoked, any protected operation — including with a token issued *before* revocation — is rejected on its next use. Token versioning means this holds even if the agent is later reactivated: previously issued tokens stay invalid permanently, and a fresh token must be minted.

To bring an agent back, use the admin-gated reactivate endpoint — pre-revocation tokens stay invalid, and the agent must mint fresh ones:

```bash
curl -X POST http://127.0.0.1:8000/agents/agent_123/reactivate \
  -H "X-Admin-Key: your_admin_endpoint_password_here"
```

If an agent's secret is lost or leaked, rotate it (this also kills every outstanding token):

```bash
curl -X POST http://127.0.0.1:8000/agents/agent_123/rotate-secret \
  -H "X-Admin-Key: your_admin_endpoint_password_here"
```

---

## Structured Audit Telemetry

Every security decision — token issued, token denied, resource accessed, agent revoked, secret rotated — is emitted as a single JSON line to stdout and stored in the `audit_logs` table. Denials are logged with the same care as successes, because a blocked attempt is exactly what a security team wants to see:

```json
{"event_id":"ba27cc2c-...","timestamp":"2026-12-28T08:03:41Z","agent_id":"crm_agent","event_type":"token_denied","outcome":"denied","scope":"crm:delete","description":"Scope 'crm:delete' not authorized for this agent.","details":{"reason":"scope_not_authorized"}}
```

Secrets and tokens are never included. Set `SCOPR_AUDIT_STDOUT=false` to silence the stdout stream (SQLite logging continues).

**Signed audit stream (Suite v4):** set `SCOPR_AUDIT_SIGNING_KEY` and every
stdout line carries an HMAC-SHA256 `sig` over the canonical record. Tripwr
with the same key quarantines forged/unsigned lines so a poisoned log cannot
trigger auto-revocation. Unset keeps the unsigned stream (backward compatible).

**Witnesr auto-sealing (optional):** set `SCOPR_WITNESR_DB` plus
`SCOPR_WITNESR_PRIVATE_KEY` (Ed25519, from `witnesr keygen`; the
`WITNESR_PRIVATE_KEY` name is also accepted) — or `SCOPR_WITNESR_KEY`
(HMAC, ≥32 chars, must differ from the JWT/admin keys) — and every
done-claim verdict, issued receipt, and claim conflict stop
(`stop_and_ask` / `duplicate_session`) seals itself into a
[Witnesr](https://github.com/markovskisystems/witnesr) hash-chained
ledger. No manual append step: the three products behave as one loop.
Off by default (no `SCOPR_WITNESR_DB` = no Witnesr import, no
behaviour change); configured-but-broken (package missing, bad key,
unopenable ledger) refuses startup rather than silently losing
evidence. Runtime ledger failures never break the verdict path: seals
queue durably in Scopr's database, retry in the background with
backoff (`SCOPR_WITNESR_RETRY_SECONDS`, default 30), and report honest
status — `witnesr_seal` field on done-claim/conflict responses,
`X-Witnesr-Seal` header on receipts, coarse state on `/health`, detail
at `GET /admin/witnesr-seal/status`, manual retry at
`POST /admin/witnesr-seal/flush`. Idempotency keys (verdict ID, receipt
content digest, conflict event ID) mean retries/restarts never
double-seal; oversize payloads seal by digest reference. Conflict
entries carry no `contract_id` (claims are not contract-linked), so
per-contract evidence packs contain verdicts + receipts, full packs
also contain conflict stops.

**Rate limiting (Suite v4):** per-agent + per-IP fixed-window limits on mint,
claims, agent and verify endpoints (429 + `Retry-After`, one `rate_limited`
audit event per window), with a much stricter bucket for authentication
failures. Defaults allow legit claim load (~170/s across agents); override via
`SCOPR_RATE_LIMIT_<BUCKET>_PER_AGENT_PER_MINUTE` / `_PER_IP_PER_MINUTE`.
Counters are per-process, so multi-worker deployments multiply the effective
limit by worker count. PoP nonces, by contrast, are stored in SQLite and hold
across processes. HTTP probes resolve once, validate every address, and
connect to the pinned IP (TLS SNI/certificate still checked against the
hostname), closing the DNS-rebinding TOCTOU.

## Prompt-Injection Honeypot Demo

`examples/prompt_injection_honeypot.py` runs a mock CRM agent provisioned with `crm:read` only. It encounters an indirect prompt injection in a customer note telling it to delete every record, attempts the out-of-scope `crm:delete`, and Scopr blocks it before the tool ever runs. The operator then revokes the agent live, and even its legitimate read access stops instantly:

```bash
export SCOPR_ADMIN_KEY="your_admin_endpoint_password_here"
python examples/prompt_injection_honeypot.py
```

## Security & Testing

Scopr ships with a 23-test `pytest` suite covering per-agent credentials (wrong-secret, cross-agent secret theft, admin-key-cannot-mint), secret rotation, agent provisioning, token tampering, scope escalation, token lifetime limits, missing/invalid JWT claims, token resurrection after reactivation, structured audit events, and instant revocation edge cases — using an isolated temporary database per run.

```bash
pytest test_security.py -v
```

---

## Agent Referee: Verdict Receipt (v0.3.11)

One signed document per job: what was approved, claimed, spent, blocked
and verified. HMAC-signed, tamper-evident — the artefact a client,
auditor or insurer actually asks for. *Authorize. Observe. Detect. Prove.*

## Agent Referee: Done-Claim Verification (v0.3.5)

Agents lie about "done" — silently failed writes, fabricated completions.
The referee does not take the agent's word: admin-registered probes
(file exists/contains, HTTP status) read reality and stamp the claim
**VERIFIED / PARTIAL / FALSE**. Only VERIFIED completes the contract.

## Agent Referee: Task Contracts (v0.3.4)

An approved job becomes a contract: intent + scopes + limits + action
budget + expiry, hashed into every token minted under it. Scope outside
the contract is denied; each verified use spends budget (an action
denied for insufficient scope never ran, so it spends nothing);
revoking the contract kills the job, not the agent. Authority is
job-bound, not agent-bound forever.

## Agent Referee: Resource Claims (v0.3.3)

Agents claim a resource with a declared intent before acting
(`claim_resource(agent, "repo:acme/backend/src", "migrate to Rust")`). If another
agent holds a conflicting claim, the referee returns a **stop-and-ask**
verdict instead of letting agents fight over shared systems. Claims
expire; readers can share; exclusive claims block everyone.

---

## Proof-of-Possession Tokens (v0.3.2)

Register an Ed25519 public key for an agent and its tokens stop being
bearer tokens: each token carries a `cnf` binding to the key, and every
verification must include a fresh signature (method, path, token id,
timestamp, nonce — 60-second window, nonce replay rejected). Stealing the
token without the private key gets an attacker nothing.

```python
from scopr.sdk.scopr_sdk import ScoprClient, generate_pop_keypair

priv, pub = generate_pop_keypair()
client = ScoprClient(agent_secret=..., pop_private_key=priv)
# provision with pop_public_key=pub, or register later:
client.register_pop_key(ADMIN_KEY, "my_agent", pub)  # kills old bearer tokens
```

---

## Security Limitations & Known Assumptions (v0.3.2)

While Scopr hardens agent execution with per-agent credentials, time-boxed verified JWTs, and instant revocation, the following architectural assumptions remain unaddressed in the current version:

1. **Bearer-Token Replay (mitigated with PoP):** agents with a registered proof-of-possession key (v0.3.2) get tokens bound to that key (`cnf` claim); verification requires a fresh Ed25519 signature, so a stolen token alone cannot be replayed. Agents *without* a registered key still use plain bearer tokens, replayable until expiry (max 60 minutes) or revocation — register a key for anything sensitive.
2. **Admin Key Compromise:** The global `SCOPR_ADMIN_KEY` can no longer mint tokens, but it can still provision agents, grant scopes, rotate secrets, and revoke agents. Treat it like a root credential and keep it out of agent processes entirely.
3. **In-Scope Misuse:** Scopr enforces *which* actions an agent may take, not whether an in-scope action is wise. An agent with `crm:read` can still read everything that scope allows — scope design and argument-level policy remain the operator's job.

---

## Project Structure

```text
scopr/
├── scopr/
│   ├── server/
│   │   ├── main.py
│   │   └── schema.sql
│   │
│   └── sdk/
│       └── scopr_sdk.py
│
├── examples/
│   └── prompt_injection_honeypot.py
├── test_security.py
├── demo_agent.py
├── agent_client.py
├── pyproject.toml
├── requirements.txt
├── .env.example
├── README.md
└── LICENSE
```

---

## Roadmap

* [x] Split admin key from JWT signing key
* [x] Token versioning (prevents resurrected tokens after reactivation)
* [x] Per-agent credentials (admin key can no longer mint tokens)
* [x] Structured JSON audit telemetry (stdout + SQLite, denials included)
* [x] Prompt-injection honeypot demo
* [x] Proof-of-Possession tokens (Ed25519, v0.3.2)
* [ ] OAuth provider integrations
* [ ] More granular, policy-based permissions
* [ ] Agent-to-agent authorization
* [ ] Cloud deployment support
* [ ] PostgreSQL support
* [x] Rate limiting (mint/claims/agent/verify + auth-failure bucket, Suite v4)
* [ ] Web-based administration dashboard
* [x] Framework examples (MCP guard, LangChain, OpenAI Agents, Claude tool use)
* [x] Agent Referee: claims, contracts, done-verification, signed receipts (v0.3.3–v0.3.8)

---

## Security Philosophy

Scopr follows a simple principle:

> **Agents should never need more access than the action they are performing requires.**

Instead of giving an autonomous system a permanent credential with broad permissions, Scopr aims to provide:

1. **Identity** — Know which agent is making the request.
2. **Authorization** — Determine exactly what that agent is allowed to do.
3. **Expiration** — Limit how long access remains valid.
4. **Revocation** — Provide an immediate way to terminate access, permanently, even across reactivation.
5. **Auditability** — Record what the agent attempted and executed.

---

## License

This project is licensed under the **Business Source License 1.1 (future versions; earlier MIT releases remain MIT)**.
