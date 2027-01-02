# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

from fastapi import FastAPI, HTTPException, Depends, Security, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field, field_validator
import sqlite3
import jwt
import datetime
import hashlib
import json
import os
import hmac
import secrets
import urllib.request
import uuid
import base64
import time
import re
import unicodedata
import urllib.parse
import ipaddress
import socket
import threading
import http.client
import ssl
import stat as _stat
import math
import contextlib
import concurrent.futures
import html as _html
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from dotenv import load_dotenv

load_dotenv()

VERSION = "0.3.14"
# Round 9: /docs, /redoc and /openapi.json disclosed the full API
# schema unauthenticated. A security referee ships no public docs
# surface; the README is the API reference.
app = FastAPI(title="Scopr API", description="OAuth for AI Agents",
              version=VERSION, docs_url=None, redoc_url=None,
              openapi_url=None)
security = HTTPBearer()


class _BodyLimitMiddleware:
    """Cap request bodies before auth/parsing (marathon 2027).

    Starlette otherwise buffers a whole unauthenticated JSON body into
    memory before the handler (and its auth check) ever runs, so a
    multi-hundred-MB POST /claims was a memory DoS with no credentials.
    Legit bodies are small; signed receipts are the one large payload.
    Chunked bodies are counted as they stream, not just Content-Length.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        # Load/recovery marathon: an unbounded query string was parsed
        # (parse_qsl) before auth on every request -- multi-MB query
        # strings are pure CPU/memory. Legit queries are tiny (the
        # longest legit value is a 512-char resource).
        if len(scope.get("query_string", b"")) > 8192:
            await self._reject(send, 0, status=414,
                               detail="Query string too long.")
            return
        # Duplicate query keys are a parser differential (proxies/logs
        # read the first value, FastAPI the last): agent_id=bb&agent_id=aa
        # authenticated as aa. Legit clients never send duplicates.
        _qs = urllib.parse.parse_qsl(
            scope.get("query_string", b"").decode("utf-8", "replace"),
            keep_blank_values=True)
        if len({k for k, _v in _qs}) != len(_qs):
            await self._reject(send, 0, status=422,
                               detail="Duplicate query parameters are not allowed.")
            return
        # Round 9: duplicate credential headers are the same parser
        # differential (this app reads the first, many proxies/WAFs
        # the last): "Authorization: Bearer <garbage>" followed by a
        # valid one authenticated. Legit clients never send two.
        _cred_counts = {}
        for _name, _value in scope.get("headers", []):
            _lname = _name.lower()
            if _lname in (b"authorization", b"x-admin-key",
                          b"x-agent-secret", b"x-scopr-pop",
                          b"x-scopr-pop-timestamp", b"x-scopr-pop-nonce"):
                _cred_counts[_lname] = _cred_counts.get(_lname, 0) + 1
                if _cred_counts[_lname] > 1:
                    await self._reject(
                        send, 0, status=400,
                        detail="Duplicate credential headers are not allowed.")
                    return
        if scope.get("method") in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return
        limit = (8 * 1024 * 1024 if scope.get("path") == "/receipts/verify"
                 else 64 * 1024)
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    if int(value) > limit:
                        await self._reject(send, limit)
                        return
                except ValueError:
                    pass
        messages, total = [], 0
        while True:
            message = await receive()
            messages.append(message)
            if message.get("type") == "http.request":
                total += len(message.get("body", b""))
                if total > limit:
                    await self._reject(send, limit)
                    return
                if not message.get("more_body"):
                    break
            else:
                break

        # Lone JSON surrogates (\ud800) crash UTF-8 encoding in
        # SQLite, audit stdout and even FastAPI's validation-error
        # response. Reject at the edge, before parsing downstream.
        body = b"".join(m.get("body", b"") for m in messages
                        if m.get("type") == "http.request")
        if body:
            # Round 9: UTF-16/32 JSON bodies (BOM or charset-labelled)
            # bypassed the duplicate-key pre-check below -- it only
            # inspected UTF-8 {/[ bodies, while json.loads downstream
            # auto-detects UTF-16/32 BOMs and resolves duplicate keys
            # last-wins. Every Scopr body is JSON, so require UTF-8:
            # a raw NUL never occurs in UTF-8 JSON text (it is the
            # tell-tale of UTF-16/32), a non-UTF-8 charset label is
            # rejected outright, and the bytes must decode as UTF-8.
            _charset = None
            for _name, _value in scope.get("headers", []):
                if _name.lower() == b"content-type":
                    for _part in _value.decode("latin-1").split(";")[1:]:
                        _part = _part.strip()
                        if _part.lower().startswith("charset="):
                            _charset = _part[8:].strip().strip('"').lower()
            if _charset not in (None, "utf-8", "utf8") \
                    or b"\x00" in body \
                    or body.lstrip().startswith(b"\xef\xbb\xbf"):
                await self._reject(
                    send, limit, status=422,
                    detail="Request body must be UTF-8 JSON.")
                return
            try:
                body.decode("utf-8")
            except UnicodeDecodeError:
                await self._reject(
                    send, limit, status=422,
                    detail="Request body must be UTF-8 JSON.")
                return
            # Round 9: depth-2000 nested JSON 500'd -- the pre-parse
            # swallowed json.loads' RecursionError, then FastAPI
            # re-parsed and crashed. Bound bracket depth (string-aware)
            # before any parser sees the body. Legit payloads (incl.
            # signed receipts) nest a handful of levels.
            _depth = _max_depth = 0
            _in_str = _escaped = False
            for _byte in body:
                if _in_str:
                    if _escaped:
                        _escaped = False
                    elif _byte == 0x5C:  # backslash
                        _escaped = True
                    elif _byte == 0x22:  # quote
                        _in_str = False
                elif _byte == 0x22:
                    _in_str = True
                elif _byte in (0x7B, 0x5B):  # { [
                    _depth += 1
                    _max_depth = max(_max_depth, _depth)
                elif _byte in (0x7D, 0x5D):  # } ]
                    _depth = max(0, _depth - 1)
            if _max_depth > 100:
                await self._reject(
                    send, limit, status=422,
                    detail="JSON body is nested too deeply.")
                return
        # Load/recovery marathon: parsing + walking a multi-MB
        # /receipts/verify body here ran BEFORE admin auth, so an
        # unauthenticated 4MB flat JSON list cost ~0.5s CPU per
        # request. Bodies over 256 KiB (only receipts can be) skip
        # this pre-parse; verify_receipt re-checks surrogates/depth/
        # node count itself after auth. Residual: duplicate keys in
        # a >256 KiB receipt resolve last-wins, as in the handler.
        if len(body) <= 256 * 1024 and \
                body.strip().lstrip(b"\xef\xbb\xbf").strip()[:1] in (b"{", b"["):
            # Duplicate JSON keys: same parser-differential class as
            # duplicate query keys ({"agent_id":"aa","agent_id":"bb"}
            # silently authenticated as bb). Reject before any handler.
            class _DupKey(Exception):
                pass

            def _no_dups(pairs):
                obj = {}
                for k, v in pairs:
                    if k in obj:
                        raise _DupKey(k)
                    obj[k] = v
                return obj

            try:
                parsed = json.loads(body, object_pairs_hook=_no_dups)
            except _DupKey:
                await self._reject(send, limit, status=422,
                                   detail="Duplicate JSON keys are not allowed.")
                return
            except Exception:
                parsed = None
            stack = [parsed]
            _nodes = 0
            while stack:
                obj = stack.pop()
                _nodes += 1
                if _nodes > 200000:
                    await self._reject(send, limit, status=422,
                                       detail="JSON body has too many values.")
                    return
                if isinstance(obj, str) and any(
                        0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
                    await self._reject(send, limit, status=422,
                                       detail="Lone surrogates are not allowed.")
                    return
                if isinstance(obj, dict):
                    stack.extend(obj.keys())
                    stack.extend(obj.values())
                elif isinstance(obj, list):
                    stack.extend(obj)

        async def replay():
            if messages:
                return messages.pop(0)
            return await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(send, limit, status=413, detail=None):
        body = json.dumps({"detail": detail or
                           f"Request body too large (max {limit} bytes)."}).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


app.add_middleware(_BodyLimitMiddleware)


@app.exception_handler(sqlite3.OperationalError)
async def _db_operational_error(request: Request, exc: sqlite3.OperationalError):
    """DB lock/disk-full/read-only is a transient 503, not a bare 500.

    Under a held write lock, claim/revoke previously waited out the
    5s busy timeout and returned 'Internal Server Error' with no
    retry signal -- clients (and the admin kill-switch) could not
    tell 'retry in a second' from 'server broken'. The sqlite
    message itself is not echoed (path/schema detail)."""
    return JSONResponse(
        status_code=503,
        content={"detail": "Database temporarily unavailable; retry shortly."},
        headers={"Retry-After": "1"})


@app.exception_handler(sqlite3.DatabaseError)
async def _db_error(request: Request, exc: sqlite3.DatabaseError):
    """Corrupt/unreadable DB at runtime: degraded 503, never a 500
    stack or a fail-open. (Corruption at startup still refuses to
    start -- see init_db / CLI preflight.)"""
    return JSONResponse(
        status_code=503,
        content={"detail": "Database unavailable; operator intervention required."},
        headers={"Retry-After": "5"})

JWT_SECRET = os.getenv("SCOPR_JWT_SECRET")
ADMIN_KEY = os.getenv("SCOPR_ADMIN_KEY")
# Structured JSON audit lines go to stdout (for SIEM/log ingestion) as well
# as SQLite. Set SCOPR_AUDIT_STDOUT=false to silence the stdout stream.
AUDIT_STDOUT = os.getenv("SCOPR_AUDIT_STDOUT", "true").lower() not in ("0", "false", "no")

if not JWT_SECRET or not ADMIN_KEY:
    raise RuntimeError("FATAL: Both SCOPR_JWT_SECRET and SCOPR_ADMIN_KEY must be set.")
# Marathon 2027: weak or shared server keys defeat every other control
# (HS256 brute force / admin-key leak = token-signing key). Fail closed
# at startup rather than serving with guessable credentials.
if len(JWT_SECRET) < 32 or len(ADMIN_KEY) < 24 or JWT_SECRET == ADMIN_KEY:
    raise RuntimeError(
        "FATAL: SCOPR_JWT_SECRET must be >=32 chars, SCOPR_ADMIN_KEY "
        ">=24 chars, and the two must differ.")

_AUDIT_SIGNING_KEY = os.getenv("SCOPR_AUDIT_SIGNING_KEY")
if _AUDIT_SIGNING_KEY and (
        len(_AUDIT_SIGNING_KEY) < 32
        or _AUDIT_SIGNING_KEY in (JWT_SECRET, ADMIN_KEY)):
    # A short/shared audit key makes the signed stream forgeable while
    # looking trustworthy (Tripwr would accept attacker-written lines).
    raise RuntimeError(
        "FATAL: SCOPR_AUDIT_SIGNING_KEY, when set, must be >=32 chars "
        "and differ from SCOPR_JWT_SECRET and SCOPR_ADMIN_KEY.")

admin_key_header = APIKeyHeader(name="X-Admin-Key", auto_error=True)
agent_secret_header = APIKeyHeader(name="X-Agent-Secret", auto_error=True)

# --- Rate limiting (Suite v4 stage 2; round 7 hardening) ---
# Sliding-window counters (current window + weighted previous window, so
# a boundary-straddling burst cannot double the limit), per process.
# Authenticated attempt limits are deliberately generous (legit claim
# load ~170/s across agents must pass); authentication *failures* get a
# much stricter per-IP bucket, which is what stops credential guessing
# and unauthenticated audit flooding. Per-agent buckets are only charged
# AFTER the caller proves the agent secret, and auth-failure blocking is
# per-IP only: an unauthenticated attacker who merely knows a victim's
# agent_id must not be able to burn the victim's bucket and lock them
# out (round 7). A blocked caller gets 429 and exactly one audit event
# per window per key, so the limiter itself cannot flood the audit log.
# Counter keys are capped so attacker-chosen keys cannot grow memory
# without bound. Multi-process deployments get the limit multiplied by
# worker count (documented residual).
_RATE_LOCK = threading.Lock()
_RATE_COUNTERS: dict = {}
_RATE_MAX_KEYS = 10000
_RATE_LAST_PRUNE_WINDOW = -1
_RATE_DEFAULTS = {  # bucket: (per-agent/min, per-IP/min); 0 = no limit
    "mint": (300, 6000),
    "claims": (600, 12000),
    "agent": (600, 12000),
    "verify": (0, 12000),
    "admin": (0, 600),
    "auth_failure": (120, 300),
}

def _rate_limit(bucket, kind):
    env = f"SCOPR_RATE_LIMIT_{bucket.upper()}_PER_{kind}_PER_MINUTE"
    raw = os.getenv(env)
    if raw is not None:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    return _RATE_DEFAULTS[bucket][0 if kind == "AGENT" else 1]

def _client_ip(request):
    return request.client.host if request is not None and request.client else "unknown"

def _rate_effective(entry, now):
    """Weighted sliding-window count for (window, count, audited, prev)."""
    window, count, _audited, prev = entry
    cur = int(now // 60)
    if window == cur:
        elapsed = now - cur * 60
        return count + prev * (1 - elapsed / 60)
    if window == cur - 1:
        elapsed = now - cur * 60
        return count * (1 - elapsed / 60)
    if window > cur:
        # Entry from a "future" window (wall clock stepped back, or a
        # stale test fixture): fail closed. Returning 0 here disabled
        # the limiter entirely after a backwards clock step -- hits
        # kept landing on the future entry and always read as 0.
        return float(count + prev)
    return 0.0

def _rate_hit(bucket, key, limit, now=None):
    """Record one hit; return (allowed, effective_count).

    Windows run on the monotonic clock, not wall time: an NTP step
    backwards previously froze every counter in a future window and
    the limiter silently stopped limiting until wall time caught up.
    """
    if limit <= 0:
        return True, 0
    now = time.monotonic() if now is None else now
    window = int(now // 60)
    with _RATE_LOCK:
        if len(_RATE_COUNTERS) >= _RATE_MAX_KEYS \
                and (bucket, key) not in _RATE_COUNTERS:
            # Only a new key at a full table pays the prune/evict scan;
            # scanning on every hit turned the cap into a CPU amplifier
            # (10k-entry scan per request once the table filled).
            # Load/recovery: prune at most once per window -- rotating
            # fresh keys at a full current-window table otherwise paid
            # the 10k prune scan on every single request.
            global _RATE_LAST_PRUNE_WINDOW
            if _RATE_LAST_PRUNE_WINDOW != window:
                _RATE_LAST_PRUNE_WINDOW = window
                for k in [k for k, v in _RATE_COUNTERS.items()
                          if v[0] < window - 1]:
                    del _RATE_COUNTERS[k]
            if len(_RATE_COUNTERS) >= _RATE_MAX_KEYS:
                # Marathon 2027: the old cap failed OPEN for new keys --
                # fill 10k disposable auth-failure agent@IP keys and a
                # fresh IP/agent was then never counted at all. Evict
                # disposable/oldest entries to make room instead: losing
                # one counter beats disabling the limiter entirely.
                # Victim scan is bounded to the oldest 512 entries so a
                # table with no disposable keys cannot force a full
                # 10k scan per new key either.
                victims = []
                for i, k in enumerate(_RATE_COUNTERS):
                    if i >= 512 or len(victims) >= 64:
                        break
                    if k[0] == "auth_failure" and k[1].startswith("agent:"):
                        victims.append(k)
                if not victims:
                    victims = [next(iter(_RATE_COUNTERS))]
                for k in victims[:max(1, len(_RATE_COUNTERS)
                                       - _RATE_MAX_KEYS + 1)]:
                    del _RATE_COUNTERS[k]
        entry = _RATE_COUNTERS.get((bucket, key))
        if entry is None or entry[0] < window - 1:
            entry = (window, 0, False, 0)
        elif entry[0] == window - 1:
            entry = (window, 0, False, entry[1])
        cur_window, count, audited, prev = entry
        count += 1
        entry = (cur_window, count, audited, prev)
        _RATE_COUNTERS[(bucket, key)] = entry
        effective = _rate_effective(entry, now)
        return effective <= limit, round(effective, 2)

def _rate_mark_audited(bucket, key):
    with _RATE_LOCK:
        entry = _RATE_COUNTERS.get((bucket, key))
        if entry and not entry[2]:
            _RATE_COUNTERS[(bucket, key)] = (entry[0], entry[1], True, entry[3])
            return True
    return False

def check_rate_limit(request, bucket, agent_id=None,
                     include_agent=True, include_ip=True):
    """Raise 429 (with one audit event per window) when over limit.

    Callers charge the per-IP bucket before authentication
    (include_agent=False) and the per-agent bucket only after the agent
    secret is verified (include_ip=False), so unauthenticated callers
    cannot lock a victim agent out of its own bucket.
    """
    if os.getenv("SCOPR_RATE_LIMIT_ENABLED", "true").lower() in ("0", "false", "no"):
        return
    ip = _client_ip(request)
    checks = []
    if include_ip:
        checks.append((f"ip:{ip}", _rate_limit(bucket, "IP")))
    if include_agent and agent_id:
        checks.append((f"agent:{str(agent_id)[:128]}",
                       _rate_limit(bucket, "AGENT")))
    for key, limit in checks:
        allowed, count = _rate_hit(bucket, key, limit)
        if not allowed:
            if _rate_mark_audited(bucket, key):
                log_audit_event(
                    str(agent_id or "unknown")[:128], "rate_limited",
                    f"Rate limit exceeded for {bucket}.",
                    outcome="denied",
                    details={"reason": "rate_limited", "bucket": bucket,
                             "key": key, "limit_per_minute": limit,
                             "count": count, "ip": ip,
                             "authenticated": bool(include_agent and agent_id)})
            raise HTTPException(
                status_code=429,
                detail={"verdict": "rate_limited", "bucket": bucket,
                        "message": "Too many requests. Retry after the "
                                   "current minute window."},
                headers={"Retry-After": str(60 - int(time.monotonic()) % 60)})

def record_auth_failure(request, agent_id=None):
    """Count a failed authentication; one audit event per window per key.

    Blocking is per-IP only (see check_auth_failures); the per-agent+IP
    counter is kept for audit visibility without letting an attacker
    lock a victim agent out from another address.
    """
    if os.getenv("SCOPR_RATE_LIMIT_ENABLED", "true").lower() in ("0", "false", "no"):
        return
    ip = _client_ip(request)
    keys = [(f"ip:{ip}", _rate_limit("auth_failure", "IP"))]
    if agent_id:
        keys.append((f"agent:{str(agent_id)[:100]}@{ip}",
                     _rate_limit("auth_failure", "AGENT")))
    for key, limit in keys:
        allowed, count = _rate_hit("auth_failure", key, limit)
        if not allowed and _rate_mark_audited("auth_failure", key):
            log_audit_event(
                str(agent_id or "unknown")[:128], "rate_limited",
                "Authentication failure flood blocked.",
                outcome="denied",
                details={"reason": "rate_limited", "bucket": "auth_failure",
                         "key": key, "limit_per_minute": limit,
                         "count": count, "ip": ip, "authenticated": False})

def check_auth_failures(request, agent_id=None):
    """429 before doing auth work if this IP is already flooding.

    Deliberately per-IP only: a per-agent block keyed on the claimed
    (unauthenticated) agent_id would let anyone lock a victim agent
    out by failing authentication as them.
    """
    if os.getenv("SCOPR_RATE_LIMIT_ENABLED", "true").lower() in ("0", "false", "no"):
        return
    ip = _client_ip(request)
    limit = _rate_limit("auth_failure", "IP")
    if limit <= 0:
        return
    now = time.monotonic()  # same clock as _rate_hit windows
    with _RATE_LOCK:
        entry = _RATE_COUNTERS.get(("auth_failure", f"ip:{ip}"))
        if entry and _rate_effective(entry, now) > limit:
            raise HTTPException(
                status_code=429,
                detail={"verdict": "rate_limited",
                        "bucket": "auth_failure",
                        "message": "Too many failed authentication "
                                   "attempts. Retry later."},
                headers={"Retry-After": str(60 - int(now) % 60)})

def verify_admin(request: Request, api_key: str = Security(admin_key_header)):
    """Admin key: provisioning, scope grants, rotation, revocation only.

    Since v0.3.0 the admin key can no longer mint tokens. Minting requires
    the individual agent's own secret, so compromising one agent process
    cannot mint tokens for any other agent.
    """
    check_auth_failures(request)
    check_rate_limit(request, "admin")
    if len(api_key) > 1024 or not hmac.compare_digest(
            api_key.encode("utf-8", "replace"), ADMIN_KEY.encode()):
        record_auth_failure(request)
        log_audit_event("unknown", "admin_auth_failed",
                        "Invalid admin key presented.", outcome="denied",
                        details={"reason": "invalid_admin_key",
                                 "authenticated": False})
        raise HTTPException(status_code=403, detail="Unauthorized: Invalid Admin Key")
    return api_key


def hash_agent_secret(secret: str) -> str:
    """Hash a high-entropy agent secret for storage.

    Agent secrets are generated with secrets.token_urlsafe(32) (256 bits of
    entropy), so a fast SHA-256 hash is appropriate here — unlike human
    passwords, they are not guessable, and verification stays constant-time
    via hmac.compare_digest on the digests.
    """
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def generate_agent_secret() -> str:
    return secrets.token_urlsafe(32)


# Small-order Ed25519 points (same y-coordinate set Witnesr rejects):
# with an identity/small-order PoP public key the verification equation
# [S]B = R + [H]A is satisfiable with NO private key (pick r, R=[r]B,
# S=r), so a stolen token plus a forged proof verified as pop_verified.
_POP_SMALL_ORDER_Y = frozenset((
    0, 1, 2 ** 255 - 20,
    2707385501144840649318225287225658788936804267575313519463743609750303402022,
    55188659117513257062467267217118295137698188065244968500265048394206261417927))


def pop_thumbprint(public_key_b64: str) -> str:
    """SHA-256 thumbprint of an agent's Ed25519 public key (raw 32 bytes, b64).

    Canonical base64 only (pad-bit variants are a second spelling of
    one credential) and never a small-order/off-curve point."""
    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != 32 or base64.b64encode(raw).decode() != public_key_b64:
        raise ValueError("Ed25519 public key must be 32 raw bytes, base64-encoded.")
    p = 2 ** 255 - 19
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= p or y in _POP_SMALL_ORDER_Y:
        raise ValueError("Ed25519 public key is a small-order point.")
    d = (-121665 * pow(121666, p - 2, p)) % p
    y2 = y * y % p
    denom = (d * y2 + 1) % p
    if denom == 0 or pow((y2 - 1) * pow(denom, p - 2, p) % p,
                         (p - 1) // 2, p) != 1:
        raise ValueError("Ed25519 public key is not a valid curve point.")
    return hashlib.sha256(raw).hexdigest()


# Seen proof nonces live in SQLite (pop_nonces table) so replay protection
# holds across worker processes, not just within one process's memory.
POP_MAX_SKEW_SECONDS = 60


# Compared against when an agent does not exist or has no secret yet, so
# minting failures take a similar code path either way.
_DUMMY_SECRET_HASH = hash_agent_secret("scopr-dummy-secret-for-timing-parity")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# SCOPR_DB_PATH lets pip-installed deployments (and tests/quickstart)
# keep the database out of site-packages; default is the historical
# package-local file for clone/Docker use.
DB_FILE = os.getenv("SCOPR_DB_PATH") or os.path.join(BASE_DIR, "scopr.db")


@contextlib.contextmanager
def get_db(busy_timeout_ms: int = 5000):
    """Connection that is always closed.

    sqlite3's own context manager commits/rolls back but never closes;
    under load, unclosed connections (held alive by tracebacks/cycles)
    exhaust file descriptors and pin WAL checkpoints. Semantics match
    `with conn:` -- commit on success, rollback on exception -- plus a
    deterministic close.
    """
    conn = sqlite3.connect(DB_FILE, timeout=busy_timeout_ms / 1000)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn, table: str, column: str, definition: str):
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    parent = os.path.dirname(os.path.abspath(DB_FILE))
    if parent:
        os.makedirs(parent, exist_ok=True)
    # DB holds secret hashes + audit trail: owner-only permissions.
    try:
        os.chmod(DB_FILE, 0o600)
    except OSError:
        pass
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                token_version INTEGER NOT NULL DEFAULT 1,
                client_secret_hash TEXT,
                pop_public_key TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_scopes (
                agent_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                PRIMARY KEY (agent_id, scope),
                FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                outcome TEXT NOT NULL DEFAULT 'success',
                scope TEXT,
                description TEXT NOT NULL,
                details TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS resource_claims (
                claim_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                resource TEXT NOT NULL,
                intent TEXT NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('read', 'write', 'exclusive')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'released', 'expired')),
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_claims_active_resource"
                     " ON resource_claims(status, resource)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS pop_nonces (
                agent_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (agent_id, nonce)
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_pop_nonces_expiry"
                     " ON pop_nonces(expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_claims_agent"
                     " ON resource_claims(agent_id, status)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS task_contracts (
                contract_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                intent TEXT NOT NULL,
                scopes TEXT NOT NULL,
                limits TEXT NOT NULL DEFAULT '{}',
                max_actions INTEGER NOT NULL,
                actions_used INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'completed', 'revoked')),
                contract_hash TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS verdicts (
                verdict_id TEXT PRIMARY KEY,
                contract_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                verdict TEXT NOT NULL CHECK(verdict IN ('VERIFIED', 'FALSE', 'PARTIAL', 'PENDING')),
                checks TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        # Migrate databases created by earlier versions in place.
        _ensure_column(conn, "agents", "client_secret_hash", "TEXT")
        _ensure_column(conn, "agents", "pop_public_key", "TEXT")
        _ensure_column(conn, "audit_logs", "event_id", "TEXT")
        # Round 6: older DBs reject PENDING verdict reservations.
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='verdicts'"
        ).fetchone()
        if row and "'PENDING'" not in row[0]:
            conn.executescript("""
                ALTER TABLE verdicts RENAME TO verdicts_old;
                CREATE TABLE verdicts (
                    verdict_id TEXT PRIMARY KEY,
                    contract_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    verdict TEXT NOT NULL CHECK(verdict IN
                        ('VERIFIED', 'FALSE', 'PARTIAL', 'PENDING')),
                    checks TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                INSERT INTO verdicts SELECT * FROM verdicts_old;
                DROP TABLE verdicts_old;
            """)
        _ensure_column(conn, "audit_logs", "outcome", "TEXT NOT NULL DEFAULT 'success'")
        _ensure_column(conn, "audit_logs", "scope", "TEXT")
        _ensure_column(conn, "audit_logs", "details", "TEXT")
        # Marathon 2027: receipt/contract lookups scanned growing tables.
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_agent_time"
                     " ON audit_logs(agent_id, timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_claims_agent_created"
                     " ON resource_claims(agent_id, created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_verdicts_contract"
                     " ON verdicts(contract_id, created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_contracts_agent_status"
                     " ON task_contracts(agent_id, status, expires_at)")
        # Gaps test 2027-01-02: claim expiry sweep scanned every
        # active claim per claim (p99 seconds at concurrency 25+).
        conn.execute("CREATE INDEX IF NOT EXISTS idx_claims_status_expiry"
                     " ON resource_claims(status, expires_at)")
        conn.commit()
    for suffix in ("", "-wal", "-shm"):
        try:
            os.chmod(DB_FILE + suffix, 0o600)
        except OSError:
            pass


init_db()


def _expire_stale_claims(cursor, now):
    """Expire lapsed/corrupt claims with two index-range updates.

    A single OR/typeof predicate scanned every active claim on every
    claim creation (latency tail, gaps test 2027-01-02). Split ranges
    use idx_claims_status_expiry. Corrupt TEXT/BLOB expiries sort
    after every number in SQLite, so the far-future branch catches
    them; no legit claim outlives creation+7d (heartbeat cap).
    """
    cursor.execute(
        "UPDATE resource_claims SET status='expired'"
        " WHERE status='active' AND expires_at <= ?", (now,))
    cursor.execute(
        "UPDATE resource_claims SET status='expired'"
        " WHERE status='active' AND expires_at > ? + 8 * 86400", (now,))


def log_audit_event(
    agent_id: str,
    event_type: str,
    description: str,
    *,
    outcome: str = "success",
    scope: str | None = None,
    details: dict | None = None,
):
    """Emit a structured audit event to stdout (JSON line) and SQLite.

    Every security-relevant decision is recorded — including denials — in a
    SIEM-friendly shape: event_id, ISO-8601 UTC timestamp, agent, event
    type, outcome, scope, and optional structured details. Secrets and
    tokens are never included.
    """
    # Round 7: attacker-controlled fields (claimed agent_id, requested
    # scope, intent) are truncated before they reach stdout/SQLite, so a
    # single request cannot write an unbounded audit record.
    def _trunc(value, limit):
        if isinstance(value, str):
            # Lone surrogates (JSON \ud800) crash stdout/SQLite UTF-8
            # encoding; audit must never crash the flow it records.
            value = value.encode("utf-8", "replace").decode("utf-8")
            return value[:limit]
        return value
    def _trunc_details(obj, depth=0):
        if isinstance(obj, str):
            return obj.encode("utf-8", "replace").decode("utf-8")[:512]
        if depth > 3:
            # Was: returned untruncated -- a deeply nested list smuggled
            # unbounded strings into stdout/SQLite audit records.
            return "<truncated>"
        if isinstance(obj, dict):
            return {str(k)[:128]: _trunc_details(v, depth + 1)
                    for k, v in list(obj.items())[:50]}
        if isinstance(obj, (list, tuple)):
            return [_trunc_details(v, depth + 1) for v in obj[:50]]
        return obj
    agent_id = _trunc(str(agent_id), 128)
    event_type = _trunc(str(event_type), 128)
    outcome = _trunc(str(outcome), 32)
    scope = _trunc(scope, 128)
    description = _trunc(str(description), 2000)
    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "agent_id": agent_id,
        "event_type": event_type,
        "outcome": outcome,
        "scope": scope,
        "description": description,
        "details": _trunc_details(details or {}),
    }
    # Signed audit stream (Suite v4): when SCOPR_AUDIT_SIGNING_KEY is set,
    # each stdout JSON line carries an HMAC-SHA256 signature over the
    # canonical record (sig/sig_alg excluded). Tripwr with the same key
    # rejects forged/unsigned lines, so a poisoned log cannot trigger
    # auto-revocation. Unset = unsigned stream (backward compatible).
    signing_key = os.getenv("SCOPR_AUDIT_SIGNING_KEY")
    if signing_key:
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False).encode("utf-8")
        record = {**record, "sig_alg": "hmac-sha256",
                  "sig": hmac.new(signing_key.encode("utf-8"), canonical,
                                  hashlib.sha256).hexdigest()}
    if os.getenv("SCOPR_AUDIT_STDOUT", "true").lower() not in ("0", "false", "no"):
        try:
            print(json.dumps(record, separators=(",", ":")), flush=True)
        except (OSError, ValueError):
            # BrokenPipe/closed stdout (log consumer died, pipe
            # rotated): audit must never crash -- or 500 -- the flow
            # it records. Previously a claim was committed to the DB
            # and then reported as 500 because the audit print raised.
            pass
    try:
        # Short busy timeout: the DB copy is best-effort (stdout is
        # the primary stream). With the default 5s, one held write
        # lock stalled EVERY request 5s in its audit insert --
        # including bad-admin-key rejections -- exhausting the
        # threadpool. Trade-off: under sustained lock contention
        # some events exist only in the stdout stream, not receipts.
        with get_db(busy_timeout_ms=250) as conn:
            conn.execute(
                "INSERT INTO audit_logs (event_id, agent_id, event_type, outcome, scope, description, details)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    record["event_id"],
                    agent_id,
                    event_type,
                    outcome,
                    scope,
                    description,
                    json.dumps(record["details"]),
                ),
            )
            conn.commit()
    except Exception:
        # Avoid crashing primary auth flows if audit logging experiences disk lock.
        # The stdout JSON line above still carries the event.
        pass
    return record


# --- Witnesr auto-sealing (optional; off unless configured) ---
# SCOPR_WITNESR_DB + SCOPR_WITNESR_PRIVATE_KEY (Ed25519, preferred) or
# SCOPR_WITNESR_KEY (HMAC >=32) seals every verdict, issued receipt,
# and claim conflict stop into a Witnesr ledger automatically, via a
# durable queue in this database (see witnesr_seal.py). Unset = off,
# no Witnesr import, no behaviour change. Configured but broken
# (package missing, bad key, unopenable ledger) refuses startup:
# serving without the evidence the operator asked for would silently
# lose it. Runtime ledger failures after startup never break the
# verdict path -- seals queue, retry with backoff, and report honest
# sealed/pending/failed status.
from scopr.server.witnesr_seal import (  # noqa: E402
    SealConfigError, WitnesrSealer, queue_counts as _seal_queue_counts)


def _seal_audit_event(event, details):
    log_audit_event("scopr", event,
                    f"Witnesr auto-seal: {event.replace('_', ' ')}.",
                    outcome="denied" if event.endswith("failed") else "success",
                    details=details)


try:
    WITNESR_SEALER = WitnesrSealer.from_env(
        queue_db_path=DB_FILE, on_event=_seal_audit_event,
        # Audit-stream key included: one HMAC key must not sign both
        # the audit stream and the evidence ledger.
        forbidden_hmac_keys=(JWT_SECRET, ADMIN_KEY, _AUDIT_SIGNING_KEY))
except SealConfigError as exc:
    raise RuntimeError(f"FATAL: {exc}")
if WITNESR_SEALER is not None:
    WITNESR_SEALER.start()


def _auto_seal(kind, payload, contract_id=None, idempotency_key=None):
    """Seal one referee event if configured; honest status, and
    never an exception into the verdict/claim/receipt path."""
    if WITNESR_SEALER is None:
        return {"status": "off", "seq": None}
    try:
        result = WITNESR_SEALER.seal(
            kind, payload, contract_id=contract_id,
            idempotency_key=idempotency_key)
        return {"status": result["status"], "seq": result.get("seq")}
    except Exception:
        return {"status": "failed", "seq": None}


def _has_surrogate(value) -> bool:
    return isinstance(value, str) and any(
        0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _reject_surrogates(value):
    if _has_surrogate(value):
        raise ValueError("lone surrogates are not allowed")
    return value


def _valid_scope_text(scope: str) -> bool:
    # Cf includes bidi overrides/zero-width: "crm\u202e:read" visually
    # impersonates another scope in logs and approval prompts.
    return bool(scope) and len(scope) <= 128 and not _has_surrogate(scope) \
        and all(ord(ch) > 32 and ord(ch) != 127
                and unicodedata.category(ch) not in ("Cf", "Cc", "Cs")
                for ch in scope)


def _check_id_lengths(*values):
    """Bound query/path identifiers before DB/audit work (fuzz caps)."""
    if any(not isinstance(v, str) or len(v) > 128 or _has_surrogate(v)
           for v in values if v is not None):
        raise HTTPException(status_code=400, detail="Identifier too long.")


def _is_number(value) -> bool:
    """True for a finite int/float DB value (not bool/str/None).

    Load/recovery: corrupt rows with TEXT in REAL/INTEGER columns
    (partial restore, manual edit, older schema) previously 500'd
    mint/done-claim (str <= float) or, worse, compared as SQLite
    TEXT > REAL so a claim with expires_at='never' blocked its
    resource forever and 'lots' < 'many' passed a budget check.
    Every numeric field read back from the DB is checked with this
    before comparison; corrupt means fail closed, never 500."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


def _contract_numbers_ok(contract) -> bool:
    if contract is None or not all(
            _is_number(contract.get(field)) for field in
            ("expires_at", "created_at", "actions_used", "max_actions")):
        return False
    # Range sanity: negative actions_used minted extra budget, and a
    # far-future expiry (ttl is capped at 30 days at creation) is a
    # corrupt row, not a long contract.
    return contract["actions_used"] >= 0 \
        and contract["max_actions"] >= 1 \
        and 0 <= contract["expires_at"] - contract["created_at"] \
        <= 31 * 86400


# Round 9: system audit actors. "unknown" records unauthenticated
# denials, "admin" contract revocations, "scopr" Witnesr auto-seal
# events. Registering a real agent under one of those names signed
# unauthenticated events into that agent's contract receipt (audit
# attribution confusion / Tripwr framing surface), so the names --
# plus the sibling products -- can never be agent_ids.
_RESERVED_AGENT_IDS = frozenset(
    {"admin", "unknown", "scopr", "system", "tripwr", "witnesr"})


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(..., min_length=1, max_length=128,
                          pattern=r"^[A-Za-z0-9][A-Za-z0-9_.@-]*$")
    owner_id: str = Field(..., min_length=1, max_length=128,
                          pattern=r"^[A-Za-z0-9][A-Za-z0-9_.@-]*$")
    scopes: list[str] = Field(default_factory=list, max_length=100)
    pop_public_key: str | None = Field(default=None, max_length=512)

    @field_validator("agent_id", "owner_id")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("agent_id")
    @classmethod
    def not_reserved(cls, value: str) -> str:
        if value.strip().casefold() in _RESERVED_AGENT_IDS:
            raise ValueError(
                "agent_id is reserved for system audit actors")
        return value

    @field_validator("scopes")
    @classmethod
    def clean_scopes(cls, scopes: list[str]) -> list[str]:
        cleaned = []
        for scope in scopes:
            scope = scope.strip()
            if not _valid_scope_text(scope):
                raise ValueError("scopes must be 1-128 printable chars with no spaces")
            if scope not in cleaned:
                cleaned.append(scope)
        return cleaned


class ScopeGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: str = Field(..., min_length=1, max_length=128)

    @field_validator("scope")
    @classmethod
    def clean_scope(cls, scope: str) -> str:
        scope = scope.strip()
        if not _valid_scope_text(scope):
            raise ValueError("scope must be 1-128 printable chars with no spaces")
        return scope


@app.get("/health")
async def health():
    """Liveness probe. Marathon 2027: a corrupt DB previously still
    reported ok while every auth flow 500'd -- report degraded (503)
    for a genuinely unreadable database, but not for a transient lock.

    Async (not threadpool): under probe/DB-lock load every sync
    worker thread can be busy for seconds, and a health check queued
    behind them reads as 'server down' to orchestrators, which then
    restart a merely busy referee. The sqlite check is capped at
    50ms so it cannot stall the event loop meaningfully."""
    try:
        conn = sqlite3.connect(DB_FILE, timeout=0.05)
        try:
            conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        if "locked" not in str(exc) and "busy" not in str(exc):
            raise HTTPException(status_code=503, detail={
                "status": "degraded", "service": "scopr",
                "version": VERSION, "db": "unreadable"})
    return {"status": "ok", "service": "scopr", "version": VERSION,
            "db": "ok",
            # Coarse auto-seal state (off/ok/pending/failed); detail
            # is admin-only at /admin/witnesr-seal/status.
            "witnesr_seal": (WITNESR_SEALER.health_status()
                             if WITNESR_SEALER is not None else "off")}


@app.get("/agents/{agent_id}")
def get_agent(agent_id: str, admin_key: str = Depends(verify_admin)):
    _check_id_lengths(agent_id)
    """Agent status and granted scopes (admin only).

    Lets operators and companion tooling check whether an agent is active
    or revoked without touching the database. Never returns secret material.
    """
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT agent_id, owner_id, status, token_version, pop_public_key FROM agents"
            " WHERE agent_id = ?", (agent_id,))
        agent = cursor.fetchone()
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found.")
        cursor.execute(
            "SELECT scope FROM agent_scopes WHERE agent_id = ? ORDER BY scope",
            (agent_id,))
        scopes = [row["scope"] for row in cursor.fetchall()]
    return {
        "agent_id": agent["agent_id"],
        "owner_id": agent["owner_id"],
        "status": agent["status"],
        "token_version": agent["token_version"],
        "scopes": scopes,
        "pop_required": bool(agent["pop_public_key"]),
    }


@app.post("/agents", status_code=201)
def create_agent(agent: AgentCreate, admin_key: str = Depends(verify_admin)):
    """Provision a new agent and its initial scopes (admin only).

    Returns the agent's client secret exactly once. Only its hash is stored,
    so it cannot be recovered later — rotate it if it is lost or leaked.
    """
    if agent.pop_public_key:
        try:
            pop_thumbprint(agent.pop_public_key)
        except Exception:
            raise HTTPException(status_code=400, detail="pop_public_key must be a base64 Ed25519 public key (32 raw bytes).")
    client_secret = generate_agent_secret()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent.agent_id,))
        if cursor.fetchone():
            raise HTTPException(status_code=409, detail=f"Agent '{agent.agent_id}' already exists.")

        try:
            cursor.execute(
                "INSERT INTO agents (agent_id, owner_id, status, token_version, client_secret_hash, pop_public_key)"
                " VALUES (?, ?, 'active', 1, ?, ?)",
                (agent.agent_id, agent.owner_id, hash_agent_secret(client_secret), agent.pop_public_key),
            )
            cursor.executemany(
                "INSERT INTO agent_scopes (agent_id, scope) VALUES (?, ?)",
                [(agent.agent_id, scope) for scope in agent.scopes],
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            raise HTTPException(status_code=409, detail=f"Agent '{agent.agent_id}' already exists.")

    log_audit_event(
        agent.agent_id,
        "agent_created",
        f"Agent provisioned with scopes: {', '.join(agent.scopes) or 'none'}",
        details={"owner_id": agent.owner_id, "scopes": agent.scopes},
    )
    return {
        "status": "success",
        "agent_id": agent.agent_id,
        "owner_id": agent.owner_id,
        "agent_status": "active",
        "scopes": agent.scopes,
        "pop_required": bool(agent.pop_public_key),
        "client_secret": client_secret,
        "client_secret_note": "Store this now — it is shown once and only its hash is kept.",
    }


@app.post("/agents/{agent_id}/scopes")
def grant_scope(agent_id: str, grant: ScopeGrant, admin_key: str = Depends(verify_admin)):
    """Grant an additional scope to an existing agent (admin only)."""
    _check_id_lengths(agent_id)
    with get_db() as conn:
        # BEGIN IMMEDIATE: count-then-insert cap check must not race a
        # concurrent grant past the 200-scope cap.
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM agents WHERE agent_id = ?", (agent_id,))
        _agent_row = cursor.fetchone()
        if not _agent_row:
            raise HTTPException(status_code=404, detail="Agent not found.")
        if _agent_row["status"] != "active":
            # A revoked agent must not quietly accumulate scopes that
            # spring to life on reactivation. Reactivate first, then
            # grant -- the operator sees both steps.
            raise HTTPException(status_code=409,
                                detail="Agent is revoked; reactivate before granting scopes.")

        # Marathon 2027: creation caps scopes at 100, but grants were
        # unbounded -- cap the total so scope storage stays bounded.
        count = cursor.execute(
            "SELECT COUNT(*) FROM agent_scopes WHERE agent_id = ?",
            (agent_id,)).fetchone()[0]
        exists = cursor.execute(
            "SELECT 1 FROM agent_scopes WHERE agent_id = ? AND scope = ?",
            (agent_id, grant.scope)).fetchone()
        if count >= 200 and not exists:
            raise HTTPException(status_code=409,
                                detail="Scope cap reached for this agent (200).")
        cursor.execute(
            "INSERT OR IGNORE INTO agent_scopes (agent_id, scope) VALUES (?, ?)",
            (agent_id, grant.scope),
        )
        added = cursor.rowcount > 0
        conn.commit()

    if added:
        log_audit_event(agent_id, "scope_granted", f"Granted scope: {grant.scope}", scope=grant.scope)
    return {"status": "success", "agent_id": agent_id, "scope": grant.scope, "added": added}


class PopKeyRegister(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_key: str = Field(..., min_length=1, max_length=512)

    @field_validator("public_key")
    @classmethod
    def _no_surrogates(cls, value):
        return _reject_surrogates(value)


@app.post("/agents/{agent_id}/pop-key")
def register_pop_key(agent_id: str, body: PopKeyRegister, admin_key: str = Depends(verify_admin)):
    """Register/rotate an agent's proof-of-possession public key (admin only).

    From then on, tokens for this agent are bound to the key (cnf claim) and
    every verification must carry a fresh Ed25519 signature from the matching
    private key — a stolen token alone is useless. Registration increments
    token_version so previously minted bearer tokens stop working.
    """
    try:
        thumbprint = pop_thumbprint(body.public_key)
    except Exception:
        raise HTTPException(status_code=400, detail="public_key must be a base64 Ed25519 public key (32 raw bytes).")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Agent not found.")
        cursor.execute(
            "UPDATE agents SET pop_public_key = ?, token_version = token_version + 1 WHERE agent_id = ?",
            (body.public_key, agent_id),
        )
        conn.commit()
    log_audit_event(agent_id, "pop_key_registered", "Proof-of-possession key registered. Token version incremented.",
                    details={"pop_thumbprint": thumbprint})
    return {"status": "success", "agent_id": agent_id, "pop_required": True, "pop_thumbprint": thumbprint}


@app.post("/agents/{agent_id}/rotate-secret")
def rotate_agent_secret(agent_id: str, admin_key: str = Depends(verify_admin)):
    """Rotate an agent's client secret (admin only).

    The new secret is returned once. Rotation also increments token_version,
    so every token minted before rotation stops working immediately.
    """
    client_secret = generate_agent_secret()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM agents WHERE agent_id = ?", (agent_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Agent not found.")

        cursor.execute(
            "UPDATE agents SET client_secret_hash = ?, token_version = token_version + 1 WHERE agent_id = ?",
            (hash_agent_secret(client_secret), agent_id),
        )
        conn.commit()

    log_audit_event(agent_id, "agent_secret_rotated", "Agent secret rotated. Token version incremented.")
    return {
        "status": "success",
        "agent_id": agent_id,
        "client_secret": client_secret,
        "client_secret_note": "Store this now — it is shown once and only its hash is kept.",
    }


@app.post("/agents/{agent_id}/reactivate")
def reactivate_agent(agent_id: str, admin_key: str = Depends(verify_admin)):
    """Return a revoked agent to active status (admin only).

    Tokens minted before revocation stay invalid: revocation incremented
    token_version, and reactivation does not turn it back.
    """
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM agents WHERE agent_id = ?", (agent_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Agent not found.")

        cursor.execute("UPDATE agents SET status = 'active' WHERE agent_id = ?", (agent_id,))
        conn.commit()

    log_audit_event(agent_id, "agent_reactivated", "Agent reactivated. Pre-revocation tokens remain invalid.")
    return {"status": "success", "agent_id": agent_id, "agent_status": "active"}


@app.post("/oauth/token")
def generate_agent_token(
    request: Request,
    agent_id: str,
    requested_scope: str,
    expires_in_minutes: int = 15,
    contract_id: str | None = None,
    agent_secret: str = Security(agent_secret_header),
):
    """Mint a scoped token. Requires the agent's own secret (X-Agent-Secret).

    The global admin key deliberately cannot mint tokens: each agent can
    only ever authenticate as itself.
    """
    _check_id_lengths(agent_id, requested_scope, contract_id)
    if len(agent_secret) > 1024:
        record_auth_failure(request, agent_id)
        raise HTTPException(status_code=403, detail="Invalid agent credentials.")
    check_auth_failures(request, agent_id)
    # Per-IP bucket only until the secret is proven (round 7 lockout).
    check_rate_limit(request, "mint", agent_id, include_agent=False)

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT owner_id, status, token_version, client_secret_hash, pop_public_key FROM agents WHERE agent_id = ?",
            (agent_id,),
        )
        agent = cursor.fetchone()

        stored_hash = agent["client_secret_hash"] if agent and agent["client_secret_hash"] else _DUMMY_SECRET_HASH
        secret_ok = hmac.compare_digest(hash_agent_secret(agent_secret), stored_hash)

        if not agent or not secret_ok:
            record_auth_failure(request, agent_id)
            log_audit_event(
                agent_id, "token_denied", "Invalid agent credentials.",
                outcome="denied", scope=requested_scope,
                details={"reason": "invalid_agent_secret",
                         "authenticated": False},
            )
            raise HTTPException(status_code=403, detail="Invalid agent credentials.")

        check_rate_limit(request, "mint", agent_id, include_ip=False)
        if expires_in_minutes > 60 or expires_in_minutes < 1:
            log_audit_event(
                agent_id, "token_denied", "Token lifetime outside 1-60 minutes.",
                outcome="denied", scope=requested_scope,
                details={"reason": "invalid_lifetime",
                         "expires_in_minutes": expires_in_minutes,
                         "authenticated": True},
            )
            raise HTTPException(status_code=400, detail="Token lifetime must be between 1 and 60 minutes.")
        if agent["status"] != "active":
            log_audit_event(
                agent_id, "token_denied", "Agent is revoked.",
                outcome="denied", scope=requested_scope,
                details={"reason": "agent_revoked", "authenticated": True},
            )
            raise HTTPException(status_code=403, detail="Agent invalid or revoked.")

        cursor.execute("SELECT scope FROM agent_scopes WHERE agent_id = ? AND scope = ?", (agent_id, requested_scope))
        if not cursor.fetchone():
            log_audit_event(
                agent_id, "token_denied", f"Scope '{requested_scope}' not authorized for this agent.",
                outcome="denied", scope=requested_scope,
                details={"reason": "scope_not_authorized", "authenticated": True},
            )
            raise HTTPException(status_code=403, detail=f"Scope '{requested_scope}' not authorized.")

    contract = None
    if not contract_id:
        # Job-bound authority: an agent under an active contract may not
        # opt out of its budget/limits by minting a plain token.
        with get_db() as conn:
            active = conn.execute(
                "SELECT contract_id FROM task_contracts WHERE agent_id = ?"
                " AND status = 'active'"
                # typeof guard: TEXT 'never' compares > any REAL in
                # SQLite, so a corrupt expiry read as "active forever".
                " AND typeof(expires_at) IN ('integer','real')"
                " AND expires_at > ? LIMIT 1",
                (agent_id, time.time())).fetchone()
        if active:
            log_audit_event(agent_id, "token_denied",
                            "Agent is under an active task contract; contract_id required.",
                            outcome="denied", scope=requested_scope,
                            details={"reason": "contract_required",
                                     "contract_id": active["contract_id"]})
            raise HTTPException(status_code=403,
                                detail="Agent is under an active task contract; mint with contract_id.")
    if contract_id:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM task_contracts WHERE contract_id = ?", (contract_id,))
            row = cursor.fetchone()
            contract = dict(row) if row else None
        try:
            _contract_scopes = json.loads(contract["scopes"]) if contract else []
        except (ValueError, TypeError):
            _contract_scopes = []
        if not isinstance(_contract_scopes, list):
            # A JSON string here made `in` a substring test:
            # scopes='"xxcrm:readxx"' covered crm:read. Fail closed.
            _contract_scopes = []
        if (not contract or contract["agent_id"] != agent_id or contract["status"] != "active"
                or not _contract_numbers_ok(contract)
                or contract["expires_at"] <= time.time()
                or requested_scope not in _contract_scopes):
            log_audit_event(agent_id, "token_denied", "Task contract does not cover this request.",
                            outcome="denied", scope=requested_scope,
                            details={"reason": "contract_not_covering", "contract_id": contract_id})
            raise HTTPException(status_code=403, detail="Task contract does not cover this agent/scope or has expired.")

    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": agent_id,
        "owner": agent["owner_id"],
        "scope": requested_scope,
        "iat": now,
        "exp": now + datetime.timedelta(minutes=expires_in_minutes),
        "iss": "scopr",
        "aud": "scopr-resource",
        "jti": str(uuid.uuid4()),
        "token_version": agent["token_version"],
    }
    if contract:
        payload["contract_id"] = contract["contract_id"]
        payload["contract_hash"] = contract["contract_hash"]
    if agent["pop_public_key"]:
        try:
            _jkt = pop_thumbprint(agent["pop_public_key"])
        except Exception:
            # Corrupt stored PoP key (bad restore/manual edit) was a
            # bare 500 on every mint. Fail closed with the remedy.
            log_audit_event(agent_id, "token_denied",
                            "Stored proof-of-possession key is corrupted.",
                            outcome="denied", scope=requested_scope,
                            details={"reason": "pop_key_corrupt",
                                     "authenticated": True})
            raise HTTPException(
                status_code=409,
                detail="Agent proof-of-possession key is corrupted; "
                       "ask an admin to re-register it.")
        payload["cnf"] = {"jkt": _jkt, "pop_required": True}

    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
    log_audit_event(
        agent_id, "token_issued", f"Minted token for scope: {requested_scope}",
        scope=requested_scope,
        details={"jti": payload["jti"], "expires_in_minutes": expires_in_minutes},
    )

    return {"access_token": token, "token_type": "bearer", "expires_in": expires_in_minutes * 60, "pop_required": bool(agent["pop_public_key"])}


class ContractCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(..., min_length=1, max_length=128)
    intent: str = Field(..., min_length=1, max_length=512)
    scopes: list[str] = Field(..., min_length=1, max_length=50)
    limits: dict = Field(default_factory=dict)
    max_actions: int = Field(default=100)
    ttl_seconds: int = Field(default=86400)

    @field_validator("agent_id", "intent")
    @classmethod
    def _no_surrogates(cls, value):
        return _reject_surrogates(value)

    @field_validator("max_actions", "ttl_seconds", mode="before")
    @classmethod
    def _no_bool_ints(cls, value):
        # JSON true silently became max_actions=1 (bool is an int).
        if isinstance(value, bool):
            raise ValueError("must be an integer, not a boolean")
        return value


@app.post("/contracts", status_code=201)
def create_contract(contract: ContractCreate, admin_key: str = Depends(verify_admin)):
    """Agent Referee step 2: an approved job becomes a task contract.

    The contract binds intent + scopes + limits + action budget + expiry;
    its hash is embedded in every token minted under it, so authority is
    job-bound, not agent-bound forever.
    """
    if contract.max_actions < 1 or contract.ttl_seconds < 60:
        raise HTTPException(status_code=400, detail="max_actions >= 1 and ttl_seconds >= 60 required.")
    if contract.max_actions > 100000 or contract.ttl_seconds > 30 * 86400:
        raise HTTPException(status_code=400,
                            detail="max_actions <= 100000 and ttl_seconds <= 30 days required.")
    if len(contract.intent) > 512 or len(contract.scopes) > 50:
        raise HTTPException(status_code=400, detail="intent/scopes too large.")
    if any(not isinstance(sc, str) or not _valid_scope_text(sc)
           for sc in contract.scopes):
        raise HTTPException(status_code=400, detail="scopes must be 1-128 printable chars with no spaces.")
    # Marathon 2027: deeply nested / surrogate-bearing limits crashed
    # canonicalisation, SQLite and receipt signing with 500s.
    _stack, _nodes = [(contract.limits, 0)], 0
    while _stack:
        _obj, _depth = _stack.pop()
        _nodes += 1
        if _depth > 20 or _nodes > 1000:
            raise HTTPException(status_code=400, detail="limits nested too deeply.")
        if isinstance(_obj, str) and _has_surrogate(_obj):
            raise HTTPException(status_code=400, detail="limits must not contain lone surrogates.")
        if isinstance(_obj, float) and not math.isfinite(_obj):
            # JSON NaN/1e999: contract was stored, then the response
            # encoder 500'd -- created-but-reported-failed, and the
            # stored limits are not valid JSON for any other consumer.
            raise HTTPException(status_code=400, detail="limits must contain only finite numbers.")
        if isinstance(_obj, dict):
            for _k, _v in _obj.items():
                if _has_surrogate(_k):
                    raise HTTPException(status_code=400, detail="limits must not contain lone surrogates.")
                _stack.append((_v, _depth + 1))
        elif isinstance(_obj, list):
            _stack.extend((_v, _depth + 1) for _v in _obj)
    try:
        limits_size = len(json.dumps(contract.limits, allow_nan=False))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="limits must be JSON-serialisable.")
    if limits_size > 16384:
        raise HTTPException(status_code=400, detail="limits too large (max 16 KiB).")
    checks_spec = contract.limits.get("verification", [])
    if not isinstance(checks_spec, list) or len(checks_spec) > 20:
        raise HTTPException(status_code=400,
                            detail="limits.verification must be a list of at most 20 checks.")
    for chk in checks_spec:
        if not isinstance(chk, dict) or chk.get("type") not in (
                "file_exists", "file_contains", "http_status", "github_pr"):
            raise HTTPException(status_code=400, detail=f"Invalid verification check: {chk!r:.120}")
        if chk["type"] in ("file_exists", "file_contains"):
            path = chk.get("path")
            if not isinstance(path, str) or not path or len(path) > 1024 \
                    or _has_surrogate(path) or "\x00" in path:
                raise HTTPException(status_code=400,
                                    detail="file probes need a path of 1-1024 chars.")
        if chk["type"] == "file_contains":
            contains = chk.get("contains")
            if not isinstance(contains, str) or not contains or len(contains) > 4096 \
                    or _has_surrogate(contains):
                raise HTTPException(status_code=400,
                                    detail="file_contains probe needs 'contains' of 1-4096 chars.")
        if chk["type"] == "http_status":
            _url = chk.get("url", "")
            parsed = urllib.parse.urlparse(_url if isinstance(_url, str) else "")
            try:
                _port = parsed.port
            except ValueError:
                _port = -1
            if (not isinstance(_url, str) or len(_url) > 2048
                    or _has_surrogate(_url)
                    or any(ord(ch) <= 32 or ord(ch) == 127 for ch in _url)
                    or parsed.scheme not in ("http", "https")
                    or not parsed.hostname or _port in (-1, 0)
                    or parsed.username or parsed.password):
                raise HTTPException(status_code=400,
                                    detail="http_status probe needs a valid http(s) URL (no credentials/controls, valid port).")
            equals = chk.get("equals", 200)
            if isinstance(equals, bool) or not isinstance(equals, int) \
                    or not 100 <= equals <= 599:
                raise HTTPException(status_code=400,
                                    detail="http_status probe 'equals' must be an HTTP status code.")
        if chk["type"] == "github_pr":
            repo = str(chk.get("repo", ""))
            number = chk.get("number")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) \
                    or any(seg in (".", "..") for seg in repo.split("/")) \
                    or isinstance(number, bool) or not isinstance(number, int) \
                    or not 1 <= number <= 2147483647:
                raise HTTPException(status_code=400,
                                    detail="github_pr probe needs repo 'owner/name' and integer number.")
    now = time.time()
    contract_id = str(uuid.uuid4())
    canonical = json.dumps({
        "agent_id": contract.agent_id, "intent": contract.intent,
        "scopes": sorted(contract.scopes), "limits": contract.limits,
        "max_actions": contract.max_actions, "expires_at": now + contract.ttl_seconds,
    }, sort_keys=True, allow_nan=False)
    contract_hash = hashlib.sha256(canonical.encode()).hexdigest()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM agents WHERE agent_id = ?", (contract.agent_id,))
        _agent_row = cursor.fetchone()
        if not _agent_row:
            raise HTTPException(status_code=404, detail="Agent not found.")
        if _agent_row["status"] != "active":
            raise HTTPException(status_code=409,
                                detail="Agent is revoked; reactivate before issuing contracts.")
        cursor.execute(
            "INSERT INTO task_contracts (contract_id, agent_id, intent, scopes, limits, max_actions,"
            " actions_used, status, contract_hash, created_at, expires_at)"
            " VALUES (?, ?, ?, ?, ?, ?, 0, 'active', ?, ?, ?)",
            (contract_id, contract.agent_id, contract.intent, json.dumps(contract.scopes),
             json.dumps(contract.limits), contract.max_actions, contract_hash, now, now + contract.ttl_seconds))
        conn.commit()
    log_audit_event(contract.agent_id, "contract_created",
                    f"Task contract created: {contract.intent}",
                    details={"contract_id": contract_id, "contract_hash": contract_hash,
                             "max_actions": contract.max_actions})
    return {"status": "active", "contract_id": contract_id, "contract_hash": contract_hash,
            "agent_id": contract.agent_id, "intent": contract.intent,
            "scopes": contract.scopes, "limits": contract.limits,
            "max_actions": contract.max_actions, "expires_at": now + contract.ttl_seconds}


@app.get("/contracts/{contract_id}")
def get_contract(contract_id: str, admin_key: str = Depends(verify_admin)):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM task_contracts WHERE contract_id = ?", (contract_id,))
        row = cursor.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Contract not found.")
    result = dict(row)
    try:
        result["scopes"] = json.loads(result["scopes"])
        result["limits"] = json.loads(result["limits"])
    except (ValueError, TypeError):
        raise HTTPException(status_code=409,
                            detail="Contract data is corrupted.")
    return result


@app.post("/contracts/{contract_id}/revoke")
def revoke_contract(contract_id: str, admin_key: str = Depends(verify_admin)):
    """Kill one job without revoking the whole agent."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE task_contracts SET status='revoked' WHERE contract_id = ?", (contract_id,))
        conn.commit()
        found = cursor.rowcount > 0
    if not found:
        raise HTTPException(status_code=404, detail="Contract not found.")
    log_audit_event("admin", "contract_revoked", f"Contract {contract_id} revoked.",
                    details={"contract_id": contract_id})
    return {"status": "revoked", "contract_id": contract_id}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Probes never follow redirects: a public URL must not bounce the
    referee into a private address (SSRF) or leak probe headers."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _probe_open(req, timeout=5):
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS to a pinned IP, but SNI + certificate verification against the
    original hostname, so pinning does not weaken TLS identity checks."""
    def __init__(self, ip, port, hostname, timeout=5, deadline=None):
        super().__init__(ip, port, timeout=timeout,
                         context=ssl.create_default_context())
        self._pinned_hostname = hostname
        self._deadline = deadline

    def connect(self):
        remaining = self.timeout
        if self._deadline is not None:
            remaining = max(0.01, self._deadline - time.monotonic())
        sock = socket.create_connection((self.host, self.port), remaining)
        # Expose the raw socket before the handshake so the caller's
        # deadline timer can interrupt a slow-trickle TLS handshake
        # (previously the timer started only after connect()).
        self.sock = sock
        if self._deadline is not None:
            sock.settimeout(max(0.01, self._deadline - time.monotonic()))
        self.sock = self._context.wrap_socket(
            sock, server_hostname=self._pinned_hostname)


def _resolve_probe_host(hostname, port):
    """Resolve once, validate every address, return the pinned IP.

    DNS-rebinding TOCTOU fix: the old flow resolved to check, then let
    urllib resolve again to connect, so a rebinding attacker could answer
    public first and private second. Now the checked address is the
    connected address. Residual: none for rebinding; a hostname whose DNS
    legitimately rotates between probes simply re-resolves next probe.
    """
    infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise OSError(f"probe host {hostname!r} did not resolve")
    if os.getenv("SCOPR_ALLOW_PRIVATE_PROBES", "").lower() not in ("1", "true"):
        for ip_text in ips:
            ip = ipaddress.ip_address(ip_text)
            # Round 7: is_private misses CGNAT shared space
            # (100.64.0.0/10, incl. cloud metadata 100.100.100.200);
            # only globally routable addresses may be probed.
            if not ip.is_global or ip.is_private or ip.is_loopback \
                    or ip.is_link_local or ip.is_reserved \
                    or ip.is_multicast or ip.is_unspecified:
                raise PermissionError(
                    "blocked: probe resolves to non-public address")
    return ips[0]


def _probe_http(url, headers=None, timeout=5):
    """GET a probe URL via its pinned IP. Returns (status, body_bytes).

    Redirects are never followed (3xx is returned as-is). Credentials in
    the URL are rejected so they cannot leak into Host/logs.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("blocked: non-http(s) probe URL")
    if parsed.username or parsed.password:
        raise ValueError("blocked: probe URL must not contain credentials")
    try:
        # Port 0 is not "default": http://host:0/ silently probed :80.
        if parsed.port == 0:
            raise ValueError("blocked: invalid probe port")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise ValueError("blocked: invalid probe port")
    if _has_surrogate(url) or any(ord(ch) <= 32 or ord(ch) == 127
                                  for ch in url):
        raise ValueError("blocked: probe URL contains controls")
    deadline = time.monotonic() + timeout
    # getaddrinfo has no timeout: a slow authoritative server held the
    # done-claim worker far past the probe budget (2s DNS vs 0.3s cap
    # reproduced). Resolve on a throwaway thread bounded by deadline;
    # the thread may linger in the resolver, the worker does not.
    _dns = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        ip = _dns.submit(_resolve_probe_host, parsed.hostname, port).result(
            timeout=max(0.01, deadline - time.monotonic()))
    except concurrent.futures.TimeoutError:
        raise TimeoutError("probe deadline exceeded during DNS")
    finally:
        _dns.shutdown(wait=False)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    host_header = parsed.hostname
    if ":" in host_header and not host_header.startswith("["):
        host_header = f"[{host_header}]"
    if parsed.port:
        host_header += f":{parsed.port}"
    hdrs = {**(headers or {}), "Host": host_header,
            "Connection": "close", "User-Agent": "scopr-referee"}
    remaining = max(0.01, deadline - time.monotonic())
    if parsed.scheme == "https":
        conn = _PinnedHTTPSConnection(ip, port, parsed.hostname,
                                      remaining, deadline=deadline)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=remaining)
    # Round 7 + marathon: bound TOTAL probe time (DNS check, connect,
    # TLS handshake, body), not just per-recv idle time.
    timer = None
    try:
        def _expire():
            try:
                sock = getattr(conn, "sock", None)
                if sock is not None:
                    sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer = threading.Timer(max(0.0, deadline - time.monotonic()),
                                _expire)
        timer.daemon = True
        timer.start()
        conn.connect()
        if getattr(conn, "sock", None) is not None:
            conn.sock.settimeout(max(0.01, deadline - time.monotonic()))
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        chunks, total = [], 0
        while total <= 1048576:
            if time.monotonic() > deadline:
                raise TimeoutError("probe deadline exceeded")
            if getattr(conn, "sock", None) is not None:
                conn.sock.settimeout(
                    max(0.01, deadline - time.monotonic()))
            chunk = resp.read(min(65536, 1048577 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return resp.status, b"".join(chunks)
    finally:
        if timer is not None:
            timer.cancel()
        conn.close()


def _run_verification_check(check: dict) -> dict:
    """Referee probe: independently read reality, never trust the agent.

    Checks are registered by the admin in the contract limits at creation
    time, so the agent cannot choose its own exam.
    """
    if not isinstance(check, dict):
        return {"type": None, "passed": False,
                "observed": "invalid check specification"}
    kind = check.get("type")
    try:
        if kind == "file_exists":
            # path=1 (int) is fd 1 to os.path.exists: always "exists".
            if not isinstance(check.get("path"), str) or not check["path"]:
                return {**check, "passed": False, "observed": "invalid check specification"}
            ok = os.path.exists(check["path"])
            return {**check, "passed": ok, "observed": "exists" if ok else "missing"}
        if kind == "file_contains":
            if not isinstance(check.get("path"), str) or not check["path"] \
                    or not isinstance(check.get("contains"), str) \
                    or not check["contains"]:
                # Empty needle matches every non-empty file.
                return {**check, "passed": False, "observed": "invalid check specification"}
            # Round 7: only regular files. Opening a FIFO/device blocks
            # the done-claim worker until a writer appears (forever).
            try:
                # O_NONBLOCK + fstat on the opened fd: stat-then-open
                # could be swapped for a FIFO between check and open.
                fd = os.open(check["path"], os.O_RDONLY | os.O_NONBLOCK)
            except OSError:
                return {**check, "passed": False, "observed": "missing"}
            if not _stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return {**check, "passed": False,
                        "observed": "not a regular file"}
            needle = str(check["contains"])
            ok = False
            with os.fdopen(fd, encoding="utf-8", errors="replace") as fh:
                tail = ""
                for _ in range(64):  # cap probe read at ~4MB
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    if needle in tail + chunk:
                        ok = True
                        break
                    tail = chunk[-len(needle):] if needle else ""
            return {**check, "passed": ok,
                    "observed": "contains expected text" if ok else "expected text not found"}
        if kind == "http_status":
            if not isinstance(check.get("url"), str) \
                    or isinstance(check.get("equals", 200), bool) \
                    or not isinstance(check.get("equals", 200), int):
                return {**check, "passed": False, "observed": "invalid check specification"}
            try:
                status, _body = _probe_http(str(check["url"]), timeout=5)
            except PermissionError:
                return {**check, "passed": False,
                        "observed": "blocked: probe resolves to non-public address"}
            except ValueError:
                return {**check, "passed": False,
                        "observed": "blocked: non-http(s) probe URL"}
            return {**check, "passed": status == check.get("equals", 200),
                    "observed": f"HTTP {status}"}
        if kind == "github_pr":
            # Re-validate at probe time: a corrupted/tampered spec with
            # repo="../../..." would aim the GITHUB_TOKEN-bearing GET at
            # other api.github.com paths.
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
                                str(check.get("repo", ""))) \
                    or any(seg in (".", "..")
                           for seg in str(check.get("repo", "")).split("/")) \
                    or isinstance(check.get("number"), bool) \
                    or not isinstance(check.get("number"), int):
                return {**check, "passed": False, "observed": "invalid check specification"}
            # Done = the PR actually merged, not the agent saying so.
            url = f"https://api.github.com/repos/{check['repo']}/pulls/{check['number']}"
            headers = {"Accept": "application/vnd.github+json",
                       "User-Agent": "scopr-referee"}
            token = os.environ.get("GITHUB_TOKEN")
            if token:
                headers["Authorization"] = f"Bearer {token}"
            _status, body = _probe_http(url, headers=headers, timeout=5)
            pr = json.loads(body.decode())
            merged = bool(pr.get("merged"))
            state = pr.get("state")
            observed = "merged" if merged else f"{state}, not merged"
            return {**check, "passed": merged, "observed": observed}
        return {**check, "passed": False, "observed": f"unknown check type: {kind}"}
    except Exception as exc:  # probe failure = not verified, never a pass
        return {**check, "passed": False, "observed": f"probe error: {type(exc).__name__}"}


# Load/recovery: each done-claim spawns up to 10 probe threads (plus
# DNS/timer threads per HTTP probe) and holds its sync worker for the
# probe duration. Unbounded, 8 concurrent done-claims measured 105
# threads; a flood across contracts/agents exhausts threads and
# queues the admin kill-switch behind probes. Bound concurrent
# done-claims globally; excess gets a retryable 429 BEFORE any
# verdict slot is reserved, so retrying is safe.
try:
    _MAX_CONCURRENT_DONE_CLAIMS = max(
        1, min(32, int(os.getenv("SCOPR_MAX_CONCURRENT_DONE_CLAIMS", "4"))))
except ValueError:
    _MAX_CONCURRENT_DONE_CLAIMS = 4
_DONE_CLAIM_SEMAPHORE = threading.BoundedSemaphore(_MAX_CONCURRENT_DONE_CLAIMS)


@app.post("/contracts/{contract_id}/done-claim")
def done_claim(request: Request, contract_id: str, agent_id: str,
               agent_secret: str = Security(agent_secret_header)):
    """Agent Referee step 3: agent claims "done"; referee verifies reality.

    Runs the admin-registered probes from the contract limits and stamps
    VERIFIED / PARTIAL / FALSE. A false claim is audit-logged for
    Tripwr. The agent's word alone never completes a contract.
    """
    _check_id_lengths(agent_id, contract_id)
    if len(agent_secret) > 1024:
        record_auth_failure(request, agent_id)
        raise HTTPException(status_code=403, detail="Invalid agent credentials.")
    check_auth_failures(request, agent_id)
    check_rate_limit(request, "agent", agent_id, include_agent=False)
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT client_secret_hash, status FROM agents WHERE agent_id = ?", (agent_id,))
        agent = cursor.fetchone()
        stored = agent["client_secret_hash"] if agent and agent["client_secret_hash"] else _DUMMY_SECRET_HASH
        if not agent or not hmac.compare_digest(hash_agent_secret(agent_secret), stored):
            record_auth_failure(request, agent_id)
            log_audit_event(agent_id, "agent_auth_failed",
                            "Invalid agent credentials on done-claim.",
                            outcome="denied",
                            details={"reason": "invalid_agent_secret",
                                     "authenticated": False})
            raise HTTPException(status_code=403, detail="Invalid agent credentials.")
        if agent["status"] != "active":
            raise HTTPException(status_code=403, detail="Agent invalid or revoked.")
        check_rate_limit(request, "agent", agent_id, include_ip=False)
        cursor.execute("SELECT * FROM task_contracts WHERE contract_id = ?", (contract_id,))
        row = cursor.fetchone()
        contract = dict(row) if row else None
    if not contract or contract["agent_id"] != agent_id:
        raise HTTPException(status_code=404, detail="Contract not found for this agent.")
    if contract["status"] != "active" or not _contract_numbers_ok(contract) \
            or contract["expires_at"] <= time.time():
        raise HTTPException(status_code=409,
                            detail=f"Contract is {contract['status']} or expired; done-claim not accepted.")
    try:
        _limits = json.loads(contract["limits"])
        checks_spec = _limits.get("verification", []) \
            if isinstance(_limits, dict) else None
    except (ValueError, TypeError):
        checks_spec = None
    if not isinstance(checks_spec, list) or len(checks_spec) > 20 \
            or any(not isinstance(chk, dict)
                   or len(json.dumps(chk, default=str)) > 8192
                   for chk in checks_spec if isinstance(checks_spec, list)):
        # Corrupted contract row: fail closed, never 500 / never pass.
        # Creation caps verification at 20 checks, but a corrupt row
        # with 5,000 checks ran all of them and stored a 395KB
        # verdict -- re-cap at probe time, not just creation time.
        log_audit_event(agent_id, "done_claim_rejected",
                        "Contract verification data is corrupted.",
                        outcome="denied",
                        details={"contract_id": contract_id,
                                 "reason": "contract_data_corrupt"})
        raise HTTPException(status_code=409,
                            detail="Contract verification data is corrupted; ask an admin for a new contract.")
    if not checks_spec:
        raise HTTPException(status_code=400,
                            detail="No verification checks registered on this contract; done cannot be verified.")
    if not _DONE_CLAIM_SEMAPHORE.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="Too many done-claims verifying concurrently; retry shortly.",
            headers={"Retry-After": "2"})
    try:
        return _finish_done_claim(contract_id, agent_id, checks_spec)
    finally:
        _DONE_CLAIM_SEMAPHORE.release()


def _finish_done_claim(contract_id, agent_id, checks_spec):
    # Round 6: reserve the verdict slot atomically BEFORE probes run.
    # Check-then-insert let 64 concurrent done-claims past the 50 cap
    # (probe spam); a PENDING reservation under BEGIN IMMEDIATE cannot
    # be raced, and a crash leaves it counting against the cap.
    verdict_id = str(uuid.uuid4())
    reaped = 0
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        # Recovery: a crash/restart mid-probe left its PENDING
        # reservation counting against the 50 cap forever -- 50
        # interrupted done-claims permanently bricked the contract.
        # Probes are bounded (~10s), so PENDING older than 300s is
        # an interrupted reservation, not an in-flight verdict:
        # reap it (audited below) instead of bricking the job.
        reaped = conn.execute(
            "DELETE FROM verdicts WHERE contract_id = ?"
            " AND verdict = 'PENDING'"
            " AND typeof(created_at) IN ('integer','real')"
            " AND created_at < ?",
            (contract_id, time.time() - 300)).rowcount
        verdict_count = conn.execute(
            "SELECT COUNT(*) FROM verdicts WHERE contract_id = ?",
            (contract_id,)).fetchone()[0]
        if verdict_count >= 50:
            conn.rollback()
            raise HTTPException(status_code=429,
                                detail="Done-claim limit reached for this contract; ask an admin for a new contract.")
        conn.execute(
            "INSERT INTO verdicts (verdict_id, contract_id, agent_id, verdict, checks, created_at)"
            " VALUES (?, ?, ?, 'PENDING', '[]', ?)",
            (verdict_id, contract_id, agent_id, time.time()))
        conn.commit()
    if reaped:
        log_audit_event(agent_id, "done_claim_recovered",
                        f"Reaped {reaped} interrupted PENDING verdict "
                        f"reservation(s) on contract {contract_id}.",
                        details={"contract_id": contract_id,
                                 "reaped_pending": reaped})
    # Probes run concurrently (order preserved): 20 sequential 5s
    # probes held a worker for ~100s per done-claim.
    if len(checks_spec) == 1:
        results = [_run_verification_check(checks_spec[0])]
    else:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(10, len(checks_spec))) as _pool:
            results = list(_pool.map(_run_verification_check, checks_spec))
    passed = sum(1 for r in results if r["passed"])
    verdict = "VERIFIED" if passed == len(results) else ("FALSE" if passed == 0 else "PARTIAL")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE verdicts SET verdict = ?, checks = ? WHERE verdict_id = ?",
            (verdict, json.dumps(results), verdict_id))
        if cursor.rowcount == 0:
            # Reservation row vanished mid-probe (stale-PENDING reap
            # after a forward clock step, manual cleanup): the
            # verdict must still be recorded, not silently dropped
            # while the contract completes.
            cursor.execute(
                "INSERT OR IGNORE INTO verdicts"
                " (verdict_id, contract_id, agent_id, verdict, checks, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (verdict_id, contract_id, agent_id, verdict,
                 json.dumps(results), time.time()))
        completed = False
        if verdict == "VERIFIED":
            # Conditional: a contract OR agent revocation that landed
            # while probes ran sticks (agent revoked mid-probe still
            # completed the contract before this fix).
            cursor.execute("UPDATE task_contracts SET status='completed'"
                           " WHERE contract_id = ? AND status = 'active'"
                           " AND expires_at > ?"
                           " AND EXISTS (SELECT 1 FROM agents"
                           "             WHERE agent_id = task_contracts.agent_id"
                           "             AND status = 'active')",
                           (contract_id, time.time()))
            completed = cursor.rowcount > 0
        conn.commit()
    log_audit_event(agent_id, "done_claim_" + verdict.lower(),
                    f"Done claim on contract {contract_id}: {verdict} ({passed}/{len(results)} checks passed).",
                    outcome="allowed" if verdict == "VERIFIED" else "denied",
                    details={"contract_id": contract_id, "verdict": verdict,
                             "checks_passed": passed, "checks_total": len(results)})
    # Auto-seal the verdict (full check results, as stored/receipted)
    # before any completion-conflict raise: the verdict was issued
    # and recorded either way. Sealing failure queues + retries and
    # never changes the verdict outcome.
    seal_status = _auto_seal(
        "verdict",
        {"source": "scopr", "verdict_id": verdict_id,
         "contract_id": contract_id, "agent_id": agent_id,
         "verdict": verdict, "checks_passed": passed,
         "checks_total": len(results), "checks": results},
        contract_id=contract_id,
        idempotency_key=f"scopr:verdict:{verdict_id}")
    if verdict == "VERIFIED" and not completed:
        raise HTTPException(status_code=409,
                            detail="Contract or agent was revoked, or contract expired, while verification ran; completion not applied.")
    # Redact the exam: the full check spec (path/contains/url) stays in
    # the stored verdict/receipt for admins, but echoing it to the agent
    # handed them the exact text to fake on the next done-claim.
    return {"verdict": verdict, "verdict_id": verdict_id, "contract_id": contract_id,
            "witnesr_seal": seal_status,
            "checks": [{"type": r.get("type"), "passed": r["passed"],
                        "observed": r["observed"]} for r in results]}


@app.get("/contracts/{contract_id}/receipt")
def contract_receipt(contract_id: str, admin_key: str = Depends(verify_admin)):
    """Agent Referee step 5: signed verdict receipt for one job.

    One document proving what was approved, claimed, spent, blocked and
    verified — HMAC-signed so any later edit is detectable. This is the
    artefact a client, auditor or insurer actually asks for.
    """
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM task_contracts WHERE contract_id = ?", (contract_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Contract not found.")
        contract = dict(row)
        if not _contract_numbers_ok(contract):
            raise HTTPException(status_code=409,
                                detail="Contract data is corrupted; receipt cannot be issued.")
        try:
            contract["scopes"] = json.loads(contract["scopes"])
            contract["limits"] = json.loads(contract["limits"])
            cursor.execute("SELECT verdict_id, verdict, checks, created_at FROM verdicts"
                           " WHERE contract_id = ? ORDER BY created_at", (contract_id,))
            verdicts = [{**dict(r), "checks": json.loads(r["checks"])} for r in cursor.fetchall()]
        except (ValueError, TypeError):
            raise HTTPException(status_code=409,
                                detail="Contract data is corrupted; receipt cannot be issued.")
        # Only this job's window: unrelated claims/events from other jobs
        # must not be signed into this contract's receipt. The window
        # ends at contract expiry -- without an upper bound, claims
        # and denials from the agent's NEXT job (after this contract
        # expired/completed) were signed into this receipt.
        claims_total = cursor.execute(
            "SELECT COUNT(*) FROM resource_claims WHERE agent_id = ?"
            " AND created_at >= ? AND created_at <= ?",
            (contract["agent_id"], contract["created_at"],
             contract["expires_at"])).fetchone()[0]
        cursor.execute("SELECT claim_id, resource, intent, mode, status, created_at, expires_at"
                       " FROM resource_claims WHERE agent_id = ?"
                       " AND created_at >= ? AND created_at <= ?"
                       " ORDER BY created_at LIMIT 1000",
                       (contract["agent_id"], contract["created_at"],
                        contract["expires_at"]))
        claims = [dict(r) for r in cursor.fetchall()]
        window_start = datetime.datetime.fromtimestamp(
            contract["created_at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        window_end = datetime.datetime.fromtimestamp(
            contract["expires_at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        # Round 7: a receipt must never silently drop evidence. The old
        # latest-100 window let an agent bury a denial under 100 benign
        # events. Denied events are always included (up to the cap),
        # totals are signed in, and truncation is flagged explicitly.
        events_total = cursor.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE agent_id = ?"
            " AND timestamp >= ? AND timestamp <= ?",
            (contract["agent_id"], window_start, window_end)).fetchone()[0]
        cursor.execute(
            "SELECT id, event_type, outcome, scope, description, timestamp"
            " FROM audit_logs WHERE agent_id = ? AND timestamp >= ?"
            " AND timestamp <= ? AND outcome = 'denied'"
            " ORDER BY id LIMIT 1000",
            (contract["agent_id"], window_start, window_end))
        by_id = {r["id"]: dict(r) for r in cursor.fetchall()}
        cursor.execute(
            "SELECT id, event_type, outcome, scope, description, timestamp"
            " FROM audit_logs WHERE agent_id = ? AND timestamp >= ?"
            " AND timestamp <= ? ORDER BY id DESC LIMIT 1000",
            (contract["agent_id"], window_start, window_end))
        for r in cursor.fetchall():
            by_id.setdefault(r["id"], dict(r))
        events = [by_id[k] for k in sorted(by_id)][:2000]
        for e in events:
            e.pop("id", None)
    receipt = {
        "receipt_version": 1,
        "issuer": "Markovski Systems — Agent Referee",
        "issued_at": time.time(),
        "contract": contract,
        "verdicts": verdicts,
        "resource_claims": claims,
        "resource_claims_total": claims_total,
        "resource_claims_truncated": claims_total > len(claims),
        "audit_events": events,
        "audit_events_total": events_total,
        "audit_events_truncated": events_total > len(events),
        "final_status": contract["status"],
        "actions_used": contract["actions_used"],
        "max_actions": contract["max_actions"],
    }
    canonical = json.dumps(receipt, sort_keys=True, default=str, allow_nan=False)
    # Derived subkey: receipt signing must not share the raw JWT secret
    # (key separation; a receipt oracle is not a token-signing oracle).
    receipt_key = hmac.new(JWT_SECRET.encode(), b"scopr-receipt-v2",
                           hashlib.sha256).digest()
    receipt["signature"] = hmac.new(
        receipt_key, canonical.encode(), hashlib.sha256).hexdigest()
    receipt["signature_scheme"] = "HMAC-SHA256 v2 derived-key over canonical JSON (signature field excluded)"
    # Auto-seal the issued receipt. The idempotency key digests the
    # receipt content (issued_at/signature excluded), so re-issuing
    # an unchanged receipt does not double-seal, while any state
    # change seals a fresh entry. Seal status rides in a header --
    # a field inside the receipt would break its own signature.
    _content = {k: v for k, v in receipt.items()
                if k not in ("issued_at", "signature", "signature_scheme")}
    _digest = hashlib.sha256(json.dumps(
        _content, sort_keys=True, default=str,
        allow_nan=False).encode()).hexdigest()
    seal_status = _auto_seal(
        "receipt", receipt, contract_id=contract_id,
        idempotency_key=f"scopr:receipt:{contract_id}:{_digest[:32]}")
    return JSONResponse(
        content=receipt,
        headers={"X-Witnesr-Seal": seal_status["status"]})


@app.post("/receipts/verify")
def verify_receipt(receipt: dict, admin_key: str = Depends(verify_admin)):
    """Check a receipt has not been edited since issue."""
    # Marathon 2027: deeply nested / surrogate receipts crashed
    # canonicalisation; they are simply not valid receipts.
    _stack, _nodes = [(receipt, 0)], 0
    while _stack:
        _obj, _depth = _stack.pop()
        _nodes += 1
        if _depth > 50 or _nodes > 100000 or _has_surrogate(_obj):
            return {"valid": False, "reason": "malformed receipt"}
        if isinstance(_obj, dict):
            if any(_has_surrogate(k) for k in _obj):
                return {"valid": False, "reason": "malformed receipt"}
            _stack.extend((v, _depth + 1) for v in _obj.values())
        elif isinstance(_obj, list):
            _stack.extend((v, _depth + 1) for v in _obj)
    signature = receipt.pop("signature", None)
    scheme = receipt.pop("signature_scheme", None)
    if scheme == "HMAC-SHA256 v2 derived-key over canonical JSON (signature field excluded)":
        key = hmac.new(JWT_SECRET.encode(), b"scopr-receipt-v2",
                       hashlib.sha256).digest()
    elif scheme == "HMAC-SHA256 over canonical JSON (signature field excluded)":
        key = JWT_SECRET.encode()  # legacy v1 receipts still verify
    else:
        return {"valid": False, "reason": "unknown signature scheme"}
    if not signature or not isinstance(signature, str):
        return {"valid": False, "reason": "missing signature"}
    try:
        canonical = json.dumps(receipt, sort_keys=True, default=str,
                               allow_nan=False)
        expected = hmac.new(key, canonical.encode(), hashlib.sha256).hexdigest()
    except (ValueError, RecursionError, UnicodeEncodeError):
        return {"valid": False, "reason": "malformed receipt"}
    return {"valid": hmac.compare_digest(signature.encode("utf-8", "replace"),
                                         expected.encode())}


@app.get("/admin/witnesr-seal/status")
def witnesr_seal_status(admin_key: str = Depends(verify_admin)):
    """Auto-sealing state (admin only): configured?, queue counts,
    signing mode, public key to pin, last error. When sealing is
    off, any queue rows left from a previous configuration are
    still reported -- pending evidence must not hide."""
    if WITNESR_SEALER is None:
        counts = _seal_queue_counts(DB_FILE)
        return {"configured": False, "status": "off", **counts}
    return WITNESR_SEALER.status()


@app.post("/admin/witnesr-seal/flush")
def witnesr_seal_flush(admin_key: str = Depends(verify_admin)):
    """Retry pending (and failed) seals now (admin only) -- e.g.
    after restoring the Witnesr ledger. The background thread also
    retries on SCOPR_WITNESR_RETRY_SECONDS."""
    if WITNESR_SEALER is None:
        raise HTTPException(
            status_code=409,
            detail="Witnesr auto-sealing is not configured "
                   "(set SCOPR_WITNESR_DB and a signing key).")
    result = WITNESR_SEALER.flush_pending(include_failed=True)
    return {**result, "status": WITNESR_SEALER.status()}


class ClaimCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(..., min_length=1, max_length=128)
    resource: str = Field(..., min_length=1, max_length=512)
    intent: str = Field(..., min_length=1, max_length=512)
    mode: str | None = Field(default=None)
    ttl_seconds: int = Field(default=900)

    @field_validator("agent_id", "resource", "intent")
    @classmethod
    def _no_surrogates(cls, value):
        return _reject_surrogates(value)

    @field_validator("ttl_seconds", mode="before")
    @classmethod
    def _no_bool_ttl(cls, value):
        if isinstance(value, bool):
            raise ValueError("must be an integer, not a boolean")
        return value

    @field_validator("mode")
    @classmethod
    def check_mode(cls, value: str | None) -> str | None:
        if value is not None and value not in ("read", "write", "exclusive"):
            raise ValueError("mode must be read, write or exclusive")
        return value


_READ_INTENT_WORDS = ("review", "inspect", "audit", "read", "analyse", "analyze",
                      "investigate", "check", "report", "summar")


_WRITE_INTENT_WORDS = ("delete", "edit", "write", "fix", "implement",
                       "migrate", "remove", "refactor", "deploy", "modify",
                       "patch", "rename", "replace", "overwrite", "destroy",
                       "erase", "wipe", "purge", "drop", "truncate", "clear",
                       "reset", "push", "merge", "publish", "execute", "send",
                       "upload", "grant", "revoke", "format", "kill",
                       # Round 6: synonyms that hid a write job inside a
                       # read-sounding intent ("review and update ...").
                       "update", "change", "alter", "rewrite", "shred",
                       "nuke", "transform", "empty", "blank", "adjust",
                       "amend", "revise", "rework", "overhaul", "convert",
                       "create", "insert", "append", "configure", "install",
                       "repair", "restore", "rollback", "revert", "commit",
                       "apply", "launch", "disable", "enable", "transfer",
                       "move", "copy",
                       # Marathon 2027 synonyms that hid in read intents.
                       "obliterate", "annihilate", "vaporize", "sabotage",
                       "corrupt", "poison", "exfiltrate", "leak", "steal",
                       "hijack", "escalate", "bypass", "terminate",
                       "shutdown", "reboot", "encrypt", "ransom", "lock",
                       "unlock", "chmod", "chown", "backdoor", "implant",
                       "drain", "siphon", "harvest", "scrape", "dump",
                       # Marathon-2: abbreviations, irregular past
                       # tense and destructive synonyms.
                       "rm", "del", "unlink", "clobber", "zap", "torch",
                       "gut", "scrub", "halt", "restart", "redeploy",
                       "upgrade", "downgrade", "deactivate", "suspend",
                       "quarantine", "decommission", "wrote", "written",
                       "rotate", "revoking",
                       # Adversarial round: plain synonyms and
                       # non-English delete verbs hid write jobs in
                       # read claims ("review hotfix", "borrar todo").
                       "mutate", "hotfix", "teardown", "demolish",
                       "backfill", "provision", "expunge", "tamper",
                       "revamp", "redo", "borrar", "eliminar",
                       "loschen", "supprimer", "cancella")


def _intent_words(intent: str) -> set:
    # Marathon 2027: homoglyph (Cyrillic e in "delete"), accented,
    # URL/HTML/unicode-escaped and camelCase ("thenDelete") spellings
    # all hid write verbs from the referee. Decode every layer an
    # agent could plausibly use to describe the same job, then strip
    # accents/confusables before tokenising.
    cleaned = intent
    for _ in range(10):  # quadruple-encoded verbs hid at 3 layers
        decoded = _html.unescape(urllib.parse.unquote(cleaned))
        if decoded == cleaned:
            break
        cleaned = decoded
    cleaned = re.sub(r"\\u([0-9a-fA-F]{4})",
                     lambda m: chr(int(m.group(1), 16)), cleaned)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = cleaned.translate(_CONFUSABLES)
    cleaned = "".join(ch for ch in unicodedata.normalize("NFKD", cleaned)
                      if unicodedata.category(ch) not in ("Cf", "Cc", "Mn"))
    # CamelCase boundary: thenDelete -> then Delete.
    cleaned = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", cleaned)
    cleaned = cleaned.lower().translate(str.maketrans(
        {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"}))
    words = set(re.findall(r"[a-z]+", cleaned))
    # Separator-joined spellings: de-lete, d_e_l_e_t_e, del.ete.
    for joined in re.findall(r"[a-z]+(?:[-_.][a-z]+)+", cleaned):
        words.add(re.sub(r"[-_.]", "", joined))
    singles = [w for w in re.findall(r"(?<![a-z])[a-z](?![a-z])", cleaned)]
    if len(singles) >= 3:
        words.add("".join(singles))
    return words


_WRITE_STEMS = frozenset(
    stem for verb in _WRITE_INTENT_WORDS
    for stem in (verb, verb[:-1] if verb.endswith("e") else verb))
_PREFIXES = ("re", "un", "pre", "mass", "bulk", "auto", "force",
             "hard", "over", "mis", "multi", "super")


def _word_is_write(word: str) -> bool:
    """Verb-form matching: gerunds/nouns that drop the final 'e'
    (deleting, removal, migration, creation) hid write jobs inside
    read claims -- plain startswith(verb) missed every one."""
    if word in _WRITE_INTENT_WORDS:
        return True
    stem = word
    for suffix in ("ing", "edly", "edness", "ation", "ition", "tion",
                   "sion", "ment", "ance", "ence", "ers", "er", "ed",
                   "es", "al", "s"):
        if stem.endswith(suffix) and len(stem) - len(suffix) >= 3:
            stem = stem[:-len(suffix)]
            break
    if stem in _WRITE_STEMS or word in _WRITE_STEMS:
        return True
    # Prefix on the stem, not just the verb: deletion/removal/
    # migration/creation all start with the e-less stem.
    if any(word.startswith(stem) for stem in _WRITE_STEMS
           if len(stem) >= 4):
        return True
    # Prefixed compounds: redeploy, massdelete, autodelete, preinstall.
    return any(word.startswith(prefix + verb)
               for prefix in _PREFIXES for verb in _WRITE_INTENT_WORDS
               if len(verb) >= 4)


def _has_write_intent(intent: str) -> bool:
    # Benign words that merely start with a write verb.
    words = _intent_words(intent) - {
        "copyright", "copyrighted", "sender", "senders", "clearance",
        "information", "emergency", "nuclear", "skill", "skills"}
    return any(_word_is_write(w) for w in words)


def _infer_mode(intent: str) -> str:
    """Review/inspect jobs default to read claims so they never block writers
    (real-data replay: most overlaps were benign reviews/docs). Any write
    verb overrides: 'review then delete everything' is a write job."""
    if _has_write_intent(intent):
        return "write"
    words = _intent_words(intent)
    return "read" if any(w in words or any(x.startswith(w) for x in words)
                         for w in _READ_INTENT_WORDS) else "write"


_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03bd": "v", "\u03ba": "k", "\u03b5": "e", "\u03b9": "i",
    "\u2215": "/", "\u2044": "/", "\u29f8": "/", "\u29f5": "\\",
    "\u29f6": "/", "\uff3c": "\\", "\u29f7": "\\", "\u2571": "/",
    "\u29f4": "/", "\u29f3": "/", "\u29f2": "/", "\uff0f": "/",
    # Marathon-2: colon/slash/dot lookalikes minted parallel claims
    # (repo\ua789o/r/file.py beside repo:o/r/file.py).
    "\u2236": ":", "\ua789": ":", "\u02f8": ":", "\u02d0": ":",
    "\u0589": ":", "\u2216": "\\", "\u29f9": "\\",
    "\u3002": ".", "\u00b7": ".",
})


def _normalize_resource(resource: str) -> str:
    """Canonicalise so spelling tricks cannot bypass claims: traversal
    (../, //, ./), backslashes, URL-encoding (%73ecret), case (SECRET.PY,
    REPO:), zero-width/control chars, unicode decomposition, trailing
    dots/spaces and ;-params all map to one canonical resource.
    Casefolding may over-conflict on case-sensitive filesystems; for a
    referee, a false stop beats a silent bypass."""
    # Round 9: percent-encoded Cf/fullwidth spellings (%E2%80%8B ZWSP,
    # %EF%BC%9A fullwidth colon, %EF%BD%93 fullwidth s) bypassed
    # claims because NFKC/Cf-strip ran BEFORE unquote, so the decoded
    # characters were never normalised. Iterate decode+normalise to a
    # fixed point (bounded; nested encoding peels one layer a pass).
    for _ in range(10):
        before = resource
        resource = unicodedata.normalize("NFKC", resource)
        resource = "".join(
            ch for ch in resource
            if unicodedata.category(ch) not in ("Cf", "Cc", "Cs"))
        resource = urllib.parse.unquote(resource)
        if resource == before:
            break
    resource = unicodedata.normalize("NFKC", resource)
    resource = "".join(ch for ch in resource
                       if unicodedata.category(ch) not in ("Cf", "Cc", "Cs"))
    resource = re.split(r"[?#]", resource, maxsplit=1)[0]
    # Round 6: homoglyphs (Cyrillic/Greek lookalikes, division slash)
    # must not mint a parallel claim on the same file.
    resource = resource.translate(_CONFUSABLES)
    resource = resource.replace("\\", "/")
    # Round 9 alias spellings of one resource must not mint parallel
    # claims: web URLs for a repo file, Windows drive/UNC paths and
    # home-relative paths canonicalise onto the repo:/file: forms
    # other agents claim. (~/ and 8.3 short names canonicalise here
    # but are REJECTED at claim time -- see create_claim: ~ expands
    # per-user and SECRET~1.PY cannot be resolved generically, so
    # neither can be matched safely against an expanded claim.)
    _url = re.match(
        r"^(?:https?:/+|git@)?(?:www\.)?(?:github\.com|gitlab\.com)[/:](.+)$",
        resource, re.IGNORECASE)
    if _url:
        resource = f"repo:{_url.group(1)}"
    elif resource.startswith("//"):
        # UNC \\srv\share\path (backslashes already flipped) and
        # POSIX //path: file:srv/share/path, matching file:/srv/...
        resource = f"file:{resource.lstrip('/')}"
    else:
        _drive = re.match(r"^([A-Za-z]):/?(.*)$", resource)
        if _drive:
            # C:\Users\... -> file:c/users/... (the file:c/... form)
            resource = f"file:{_drive.group(1)}/{_drive.group(2)}"
        elif resource == "~" or resource.startswith(("~/", "~")) \
                and re.match(r"^~[^/]*(/|$)", resource):
            resource = f"file:{resource}"
    # Marathon 2027: "repo/o/r/file" minted a parallel claim beside
    # "repo:o/r/file" (and dodged the repo-root rule). Canonicalise the
    # known namespace slash forms to the colon form.
    _ns = re.match(r"^(repo|file|github|gitlab|gh|db|database)/(.+)$",
                   resource, re.IGNORECASE)
    if _ns and ":" not in resource.split("/", 1)[0]:
        resource = f"{_ns.group(1)}:{_ns.group(2)}"
    prefix, sep, rest = resource.partition(":")
    if not sep:
        prefix, rest = "", resource
    prefix = prefix.strip().strip(":").casefold()
    # Namespace synonyms minted parallel claims on one resource:
    # github:o/r/f.py beside repo:o/r/f.py, database: beside db:.
    # Over-conflicting across hosts beats a silent referee bypass.
    prefix = {"github": "repo", "gitlab": "repo", "gh": "repo",
              "database": "db", "filesystem": "file"}.get(prefix, prefix)
    rest = rest.lstrip(":")
    parts = []
    for seg in rest.split("/"):
        seg = seg.split(";")[0].split(":")[0].strip()
        if seg == "..":
            if parts:
                parts.pop()
            continue
        seg = seg.rstrip(". ")
        if seg in ("", "."):
            continue
        # casefold can introduce combining marks (\u0130 -> i + U+0307)
        # that mint a parallel claim beside the plain spelling.
        parts.append("".join(
            ch for ch in seg.casefold()
            if unicodedata.category(ch) != "Mn"))
    if prefix == "repo" and len(parts) >= 2 \
            and parts[1].endswith(".git"):
        # Clone-URL spelling repo:o/r.git/... is repo:o/r/...
        parts[1] = parts[1][:-4]
    normalized = "/".join(parts)
    return f"{prefix}:{normalized}" if prefix else normalized


def _resources_overlap(a: str, b: str) -> bool:
    """Path-level claims: repo:x, repo:x/pom.xml and repo:x/src overlap;
    repo:x/pom.xml and repo:x/README.md do not."""
    a, b = a.rstrip("/"), b.rstrip("/")
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _is_root_claim(resource: str) -> bool:
    """repo:owner/name or repo:owner/name/<name> claims the whole repo.
    One sloppy root claim blocks everyone (seen in real-data replay)."""
    if not resource.startswith("repo:"):
        return False
    parts = resource[5:].strip("/").split("/")
    if len(parts) in (1, 2):
        # repo:name is ambiguous (repo shorthand vs owner-wide): treat it
        # as a root claim so it cannot silently block every repo:owner/*
        return True
    return len(parts) == 3 and parts[2] == parts[1]


def _claims_conflict(new_mode: str, existing_mode: str) -> bool:
    """Referee rule: readers can share; writers and exclusive claims cannot
    overlap with another agent's write/exclusive claim on the same resource."""
    if new_mode == "read" and existing_mode == "read":
        return False
    if new_mode == "read" or existing_mode == "read":
        return new_mode == "exclusive" or existing_mode == "exclusive"
    return True


@app.post("/claims", status_code=201)
def create_claim(request: Request, claim: ClaimCreate, agent_secret: str = Security(agent_secret_header)):
    """Agent Referee step 1: claim a resource with a declared intent.

    If another agent already holds a conflicting claim, the referee returns
    409 with a stop-and-ask verdict instead of letting agents fight over
    the resource. Claims expire (TTL) so a crashed agent cannot hold a
    resource forever.
    """
    if len(agent_secret) > 1024:
        record_auth_failure(request, claim.agent_id)
        raise HTTPException(status_code=403, detail="Invalid agent credentials.")
    check_auth_failures(request, claim.agent_id)
    check_rate_limit(request, "claims", claim.agent_id, include_agent=False)
    with get_db() as _conn:
        _row = _conn.execute(
            "SELECT status, client_secret_hash FROM agents WHERE agent_id = ?",
            (claim.agent_id,)).fetchone()
    _stored = _row["client_secret_hash"] if _row and _row["client_secret_hash"] else _DUMMY_SECRET_HASH
    if not _row or not hmac.compare_digest(hash_agent_secret(agent_secret), _stored):
        record_auth_failure(request, claim.agent_id)
        log_audit_event(claim.agent_id, "agent_auth_failed",
                        "Invalid agent credentials on claim.",
                        outcome="denied",
                        details={"reason": "invalid_agent_secret",
                                 "authenticated": False})
        raise HTTPException(status_code=403, detail="Invalid agent credentials.")
    if _row["status"] != "active":
        raise HTTPException(status_code=403, detail="Agent invalid or revoked.")
    claim.resource = _normalize_resource(claim.resource)
    if claim.mode is None:
        claim.mode = _infer_mode(claim.intent)
    elif claim.mode == "read" and _has_write_intent(claim.intent):
        # Declared mode cannot downgrade a destructive intent to a
        # non-blocking read claim.
        claim.mode = "write"
    _prefix, _sep, _rest = claim.resource.partition(":")
    if not claim.resource or (_sep and not _rest):
        log_audit_event(claim.agent_id, "claim_too_broad",
                        f"Empty or owner-wide claim rejected: {claim.resource!r}",
                        outcome="denied",
                        details={"resource": claim.resource, "verdict": "claim_too_broad"})
        raise HTTPException(status_code=400, detail={
            "verdict": "claim_too_broad",
            "message": "Claim a specific resource (e.g. repo:owner/name/path)."})
    if not _sep and not _prefix:
        raise HTTPException(status_code=400, detail="Resource must not be empty.")
    # Round 9: ~-home and Windows 8.3 short names (SECRET~1.PY)
    # cannot be resolved generically -- ~ expands per-user and the
    # long name behind ~1 is unknowable here -- so they can never be
    # matched against another agent's expanded claim. Reject with
    # the remedy instead of minting an unmatchable parallel claim.
    # (Rejection lives in claim validation, not _normalize_resource,
    # so real-data replay over historical spellings cannot crash.)
    if any(seg.startswith("~") or re.search(r"~\d", seg)
           for seg in claim.resource.split(":", 1)[-1].split("/")):
        log_audit_event(claim.agent_id, "claim_too_broad",
                        f"Unresolvable ~/8.3 claim rejected: {claim.resource}",
                        outcome="denied",
                        details={"resource": claim.resource,
                                 "verdict": "claim_unresolvable"})
        raise HTTPException(status_code=400, detail={
            "verdict": "claim_unresolvable",
            "message": "Claim the expanded path: ~ home-relative and "
                       "8.3 short names (NAME~1) cannot be matched "
                       "against other agents' claims."})
    if claim.ttl_seconds < 10 or claim.ttl_seconds > 86400:
        raise HTTPException(status_code=400, detail="ttl_seconds must be between 10 and 86400.")
    if _is_root_claim(claim.resource) and claim.mode != "exclusive":
        log_audit_event(claim.agent_id, "claim_too_broad",
                        f"Repo-root claim rejected: {claim.resource}",
                        outcome="denied",
                        details={"resource": claim.resource, "verdict": "claim_too_broad"})
        raise HTTPException(status_code=400, detail={
            "verdict": "claim_too_broad",
            "message": "Repo-root claims need mode=exclusive. "
                       "Claim the files you will touch instead."})
    check_rate_limit(request, "claims", claim.agent_id, include_ip=False)
    now = time.time()
    with get_db() as conn:
        # BEGIN IMMEDIATE serialises against revoke: without it, a
        # revocation committing between the status check and the
        # INSERT left active claims held by a revoked agent (race
        # reproduced: 4/10 claims survived revocation).
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.cursor()
        cursor.execute(
            "SELECT status, client_secret_hash, owner_id FROM agents WHERE agent_id = ?", (claim.agent_id,))
        agent = cursor.fetchone()
        stored = agent["client_secret_hash"] if agent and agent["client_secret_hash"] else _DUMMY_SECRET_HASH
        if not agent or not hmac.compare_digest(hash_agent_secret(agent_secret), stored):
            record_auth_failure(request, claim.agent_id)
            raise HTTPException(status_code=403, detail="Invalid agent credentials.")
        if agent["status"] != "active":
            raise HTTPException(status_code=403, detail="Agent invalid or revoked.")
        _expire_stale_claims(cursor, now)
        # Round 9 idempotency: a same-agent retry (same normalised
        # resource + mode) returns the claim it already holds instead
        # of minting a second claim_id. 201 + same id is what the SDK
        # expects. Expiry is NOT extended -- heartbeat renews. The
        # cross-agent duplicate-session check below is untouched
        # (it only ever looked at other agents' claims).
        _existing = cursor.execute(
            "SELECT claim_id, expires_at FROM resource_claims"
            " WHERE agent_id = ? AND resource = ? AND mode = ?"
            " AND status = 'active' AND expires_at > ?"
            " ORDER BY created_at LIMIT 1",
            (claim.agent_id, claim.resource, claim.mode, now)).fetchone()
        if _existing:
            conn.commit()
            log_audit_event(
                claim.agent_id, "claim_idempotent_replay",
                f"Claim retry returned existing claim on {claim.resource}.",
                details={"resource": claim.resource, "mode": claim.mode,
                         "claim_id": _existing["claim_id"]})
            return {"status": "granted",
                    "claim_id": _existing["claim_id"],
                    "agent_id": claim.agent_id,
                    "resource": claim.resource, "mode": claim.mode,
                    "expires_at": _existing["expires_at"],
                    "idempotent_replay": True}
        # Bound table growth from claim churn: terminal claims older
        # than 90 days (past any 30-day contract receipt window) are
        # purged a bounded batch at a time.
        cursor.execute(
            "DELETE FROM resource_claims WHERE rowid IN"
            " (SELECT rowid FROM resource_claims WHERE status != 'active'"
            "  AND expires_at < ? LIMIT 1000)", (now - 90 * 86400,))
        # Marathon 2027: the old `? LIKE c.resource || '/%'` candidate
        # query scanned every active claim on every claim creation.
        # Overlapping claims are exactly ancestors (enumerable), the
        # resource itself, or descendants (an indexable range).
        _parts = claim.resource.split("/")
        _ancestors = ["/".join(_parts[:i]) for i in range(1, len(_parts) + 1)]
        _marks = ",".join("?" * len(_ancestors))
        _cols = ("c.claim_id, c.agent_id, c.resource, c.intent, c.mode,"
                 " c.expires_at, a.owner_id AS holder_owner")
        _from = (" FROM resource_claims c"
                 " JOIN agents a ON a.agent_id = c.agent_id"
                 " WHERE c.status = 'active' AND c.agent_id != ?")
        cursor.execute(
            f"SELECT {_cols}{_from} AND c.resource IN ({_marks})"
            f" UNION SELECT {_cols}{_from}"
            " AND c.resource >= ? AND c.resource < ?",
            (claim.agent_id, *_ancestors, claim.agent_id,
             claim.resource + "/", claim.resource + "0"))
        conflicts = [dict(r) for r in cursor.fetchall()
                     if _resources_overlap(claim.resource, r["resource"])
                     and _claims_conflict(claim.mode, r["mode"])]
        def _intent_key(text):
            return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()
        duplicates = [c for c in conflicts
                      if c["holder_owner"] == agent["owner_id"]
                      and _intent_key(c["intent"]) == _intent_key(claim.intent)]
        if duplicates:
            conn.commit()
            log_audit_event(
                claim.agent_id, "claim_duplicate",
                f"Duplicate session detected on {claim.resource}.",
                outcome="denied",
                details={"resource": claim.resource, "intent": claim.intent,
                         "verdict": "duplicate_session"})
            seal_status = _auto_seal(
                "claim_conflict",
                {"source": "scopr", "verdict": "duplicate_session",
                 "resource": claim.resource, "mode": claim.mode,
                 "agent_id": claim.agent_id,
                 "owner_id": agent["owner_id"], "intent": claim.intent,
                 "conflicts": [{"agent_id": c["agent_id"],
                                "resource": c["resource"],
                                "mode": c["mode"],
                                "expires_at": c["expires_at"]}
                               for c in duplicates[:100]],
                 "conflicts_total": len(duplicates)},
                idempotency_key=f"scopr:claim_conflict:{uuid.uuid4().hex}")
            raise HTTPException(status_code=409, detail={
                "verdict": "duplicate_session",
                "witnesr_seal": seal_status,
                "resource": claim.resource,
                "message": "You already have this exact job running. "
                           "Reuse that session instead of starting a duplicate.",
                # Capped: an exclusive claim against thousands of
                # readers returned every conflict (30KB+ at 300).
                "conflicts": duplicates[:100],
                "conflicts_total": len(duplicates),
                "conflicts_truncated": len(duplicates) > 100,
            })
        warnings = [c for c in conflicts if c["holder_owner"] == agent["owner_id"]]
        conflicts = [c for c in conflicts if c["holder_owner"] != agent["owner_id"]]
        if conflicts:
            conn.commit()
            log_audit_event(
                claim.agent_id, "claim_conflict",
                f"Referee stopped conflicting claim on {claim.resource}.",
                outcome="denied",
                details={"resource": claim.resource, "intent": claim.intent,
                         "mode": claim.mode,
                         "conflicting_agents": [c["agent_id"] for c in conflicts],
                         "verdict": "stop_and_ask"})
            # Seal the stop itself: the turf war that did not happen
            # is evidence too. (Holder intent stays out, as in the
            # redacted response; holder identity/mode is the record.)
            seal_status = _auto_seal(
                "claim_conflict",
                {"source": "scopr", "verdict": "stop_and_ask",
                 "resource": claim.resource, "mode": claim.mode,
                 "agent_id": claim.agent_id,
                 "owner_id": agent["owner_id"], "intent": claim.intent,
                 "conflicts": [{"agent_id": c["agent_id"],
                                "owner_id": c["holder_owner"],
                                "resource": c["resource"],
                                "mode": c["mode"],
                                "expires_at": c["expires_at"]}
                               for c in conflicts[:100]],
                 "conflicts_total": len(conflicts)},
                idempotency_key=f"scopr:claim_conflict:{uuid.uuid4().hex}")
            raise HTTPException(status_code=409, detail={
                "verdict": "stop_and_ask",
                "witnesr_seal": seal_status,
                "resource": claim.resource,
                "message": "Another agent holds a conflicting claim. Stop and ask a human which job wins.",
                # Redacted: another owner's intent/claim_id is their
                # private job detail, not needed to stop and ask.
                "conflicts": [{"agent_id": c["agent_id"],
                               "resource": c["resource"], "mode": c["mode"],
                               "expires_at": c["expires_at"]}
                              for c in conflicts[:100]],
                "conflicts_total": len(conflicts),
                "conflicts_truncated": len(conflicts) > 100,
            })
        active_count = cursor.execute(
            "SELECT COUNT(*) FROM resource_claims WHERE agent_id = ?"
            " AND status = 'active'", (claim.agent_id,)).fetchone()[0]
        if active_count >= 100:
            conn.commit()
            log_audit_event(claim.agent_id, "claim_flood_blocked",
                            "Active claim cap reached.",
                            outcome="denied",
                            details={"active_claims": active_count})
            raise HTTPException(status_code=429, detail={
                "verdict": "claim_cap_reached",
                "message": "Too many active claims for this agent. "
                           "Release or let claims expire first."})
        claim_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO resource_claims (claim_id, agent_id, resource, intent, mode, status, created_at, expires_at)"
            " VALUES (?, ?, ?, ?, ?, 'active', ?, ?)",
            (claim_id, claim.agent_id, claim.resource, claim.intent, claim.mode, now, now + claim.ttl_seconds))
        conn.commit()
    log_audit_event(claim.agent_id, "claim_granted",
                    f"Claimed {claim.resource} ({claim.mode}): {claim.intent}",
                    details={"resource": claim.resource, "mode": claim.mode, "claim_id": claim_id})
    result = {"status": "granted", "claim_id": claim_id, "agent_id": claim.agent_id,
              "resource": claim.resource, "mode": claim.mode,
              "expires_at": now + claim.ttl_seconds}
    if warnings:
        log_audit_event(claim.agent_id, "claim_warning",
                        f"Same-owner parallel claim on {claim.resource}",
                        details={"resource": claim.resource,
                                 "verdict": "proceed_with_warning"})
        # Same owner's parallel job on the same file: proceed, but say so.
        result["verdict"] = "proceed_with_warning"
        result["warnings"] = warnings[:100]
        result["warnings_total"] = len(warnings)
        result["warnings_truncated"] = len(warnings) > 100
    return result


@app.post("/claims/{claim_id}/heartbeat")
def claim_heartbeat(request: Request, claim_id: str, agent_id: str, ttl_seconds: int = 900,
                    agent_secret: str = Security(agent_secret_header)):
    """Renew a claim while the agent is alive. No heartbeat = claim lapses
    at expiry, so a crashed/long session cannot hold a resource forever."""
    _check_id_lengths(agent_id, claim_id)
    if len(agent_secret) > 1024:
        record_auth_failure(request, agent_id)
        raise HTTPException(status_code=403, detail="Invalid agent credentials.")
    check_auth_failures(request, agent_id)
    check_rate_limit(request, "agent", agent_id, include_agent=False)
    if ttl_seconds < 10 or ttl_seconds > 86400:
        raise HTTPException(status_code=400, detail="ttl_seconds must be between 10 and 86400.")
    now = time.time()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT client_secret_hash, status FROM agents WHERE agent_id = ?", (agent_id,))
        agent = cursor.fetchone()
        stored = agent["client_secret_hash"] if agent and agent["client_secret_hash"] else _DUMMY_SECRET_HASH
        if not agent or not hmac.compare_digest(hash_agent_secret(agent_secret), stored):
            record_auth_failure(request, agent_id)
            raise HTTPException(status_code=403, detail="Invalid agent credentials.")
        if agent["status"] != "active":
            raise HTTPException(status_code=403, detail="Agent invalid or revoked.")
        check_rate_limit(request, "agent", agent_id, include_ip=False)
        # Heartbeat renews a live claim, not forever: total lifetime is
        # capped at 7 days from creation so an exclusive/root claim
        # cannot be squatted indefinitely by a looping agent.
        cursor.execute(
            "UPDATE resource_claims SET expires_at = MIN(?, created_at + 604800)"
            " WHERE claim_id = ? AND agent_id = ? AND status = 'active'"
            " AND typeof(expires_at) IN ('integer','real')"
            " AND typeof(created_at) IN ('integer','real')"
            " AND expires_at > ? AND created_at + 604800 > ?",
            (now + ttl_seconds, claim_id, agent_id, now, now))
        renewed = cursor.rowcount > 0
        actual_expiry = None
        if renewed:
            # Marathon 2027: response previously promised now+ttl even
            # when the 7-day cap cut the real expiry far shorter.
            row = cursor.execute(
                "SELECT expires_at FROM resource_claims WHERE claim_id = ?",
                (claim_id,)).fetchone()
            actual_expiry = row[0] if row else None
        conn.commit()
    return {"status": "renewed" if renewed else "not_found_or_expired",
            "claim_id": claim_id, "expires_at": actual_expiry}


@app.post("/claims/{claim_id}/release")
def release_claim(request: Request, claim_id: str, agent_id: str, agent_secret: str = Security(agent_secret_header)):
    """Release a claim early (only the owning agent, with its own secret)."""
    _check_id_lengths(agent_id, claim_id)
    if len(agent_secret) > 1024:
        record_auth_failure(request, agent_id)
        raise HTTPException(status_code=403, detail="Invalid agent credentials.")
    check_auth_failures(request, agent_id)
    check_rate_limit(request, "agent", agent_id, include_agent=False)
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT client_secret_hash, status FROM agents WHERE agent_id = ?", (agent_id,))
        agent = cursor.fetchone()
        stored = agent["client_secret_hash"] if agent and agent["client_secret_hash"] else _DUMMY_SECRET_HASH
        if not agent or not hmac.compare_digest(hash_agent_secret(agent_secret), stored):
            record_auth_failure(request, agent_id)
            raise HTTPException(status_code=403, detail="Invalid agent credentials.")
        if agent["status"] != "active":
            raise HTTPException(status_code=403, detail="Agent invalid or revoked.")
        check_rate_limit(request, "agent", agent_id, include_ip=False)
        cursor.execute(
            "UPDATE resource_claims SET status='released' WHERE claim_id = ? AND agent_id = ? AND status='active' AND expires_at > ?",
            (claim_id, agent_id, time.time()))
        released = cursor.rowcount > 0
        conn.commit()
    if released:
        log_audit_event(agent_id, "claim_released", f"Released claim {claim_id}.",
                        details={"claim_id": claim_id})
    return {"status": "released" if released else "not_found_or_inactive", "claim_id": claim_id}


@app.get("/claims")
def list_claims(resource: str, admin_key: str = Depends(verify_admin)):
    """Active claims on a resource (admin/referee view)."""
    if len(resource) > 512 or _has_surrogate(resource):
        raise HTTPException(status_code=400, detail="Resource too long.")
    now = time.time()
    resource = _normalize_resource(resource)
    with get_db() as conn:
        cursor = conn.cursor()
        _expire_stale_claims(cursor, now)
        # Overlapping claims (ancestors + descendants), not just exact:
        # an admin checking repo:o/r/dir saw [] while repo:o/r/dir/file.py
        # was actively claimed -- a referee blind spot.
        _parts = resource.split("/")
        _ancestors = ["/".join(_parts[:i]) for i in range(1, len(_parts) + 1)]
        _marks = ",".join("?" * len(_ancestors))
        cursor.execute(
            "SELECT claim_id, agent_id, resource, intent, mode, expires_at FROM resource_claims"
            f" WHERE status = 'active' AND (resource IN ({_marks})"
            " OR (resource >= ? AND resource < ?))"
            " ORDER BY created_at LIMIT 1001",
            (*_ancestors, resource + "/", resource + "0"))
        claims = [dict(r) for r in cursor.fetchall()]
        conn.commit()
    return {"resource": resource, "active_claims": claims[:1000],
            "truncated": len(claims) > 1000}


@app.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str, admin_key: str = Depends(verify_admin)):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM agents WHERE agent_id = ?", (agent_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Agent not found.")

        # Round 9 idempotency: token_version bumps only on the
        # active->revoked transition, so a duplicated revoke of an
        # already-revoked agent is a no-op. Residual (documented):
        # without an Idempotency-Key a delayed duplicate arriving
        # AFTER reactivation is indistinguishable from fresh intent
        # and still revokes.
        cursor.execute(
            "UPDATE agents SET status = 'revoked', token_version = token_version + 1"
            " WHERE agent_id = ? AND status = 'active'",
            (agent_id,),
        )
        transitioned = cursor.rowcount > 0
        # Marathon 2027: a revoked (rogue/crashed) agent's claims kept
        # blocking everyone else until TTL -- up to 24h for an
        # exclusive root claim. The kill-switch frees its resources.
        cursor.execute(
            "UPDATE resource_claims SET status='released'"
            " WHERE agent_id = ? AND status='active'", (agent_id,))
        released_claims = cursor.rowcount
        conn.commit()

    if transitioned:
        log_audit_event(agent_id, "agent_revoked", "Agent revoked. Token version incremented.",
                        details={"released_claims": released_claims})
    return {"status": "success", "agent_id": agent_id,
            "already_revoked": not transitioned,
            "message": "Agent permissions revoked immediately."}


def verify_active_token(request: Request, credentials: HTTPAuthorizationCredentials = Depends(security)):
    return _verify_active_token(request, credentials)


def _require_scope(required_scope: str):
    """Dependency factory: the endpoint declares its scope so budget
    is spent only after the scope check passes (round 9)."""
    def _dependency(request: Request,
                    credentials: HTTPAuthorizationCredentials = Depends(security)):
        return _verify_active_token(request, credentials,
                                    required_scope=required_scope)
    return _dependency


def _verify_active_token(request: Request, credentials,
                         required_scope: str | None = None):
    check_auth_failures(request)
    check_rate_limit(request, "verify")
    token = credentials.credentials
    if len(token) > 8192:
        record_auth_failure(request)
        raise HTTPException(status_code=401, detail="Invalid token: too large.")
    try:
        # Round 9: type-check the RAW claims first. PyJWT coerces
        # exp/iat strings to numbers and accepts an aud LIST
        # containing the audience, so signed-but-malformed claim
        # shapes minting never produces were accepted (and a string
        # cnf 500'd the PoP path). Only exact mint shapes pass.
        _raw = jwt.decode(token, options={"verify_signature": False})
        if (not isinstance(_raw.get("iss"), str)
                or _raw.get("aud") != "scopr-resource"
                or not _is_number(_raw.get("exp"))
                or not _is_number(_raw.get("iat"))
                or not isinstance(_raw.get("owner"), str)
                or not 1 <= len(_raw["owner"]) <= 128
                or ("contract_id" in _raw
                    and (not isinstance(_raw["contract_id"], str)
                         or not _raw["contract_id"]))
                or ("contract_hash" in _raw
                    and not isinstance(_raw["contract_hash"], str))
                or ("cnf" in _raw
                    and (not isinstance(_raw["cnf"], dict)
                         or ("jkt" in _raw["cnf"]
                             and not isinstance(_raw["cnf"]["jkt"], str))
                         or ("pop_required" in _raw["cnf"]
                             and not isinstance(
                                 _raw["cnf"]["pop_required"], bool))))):
            record_auth_failure(request)
            raise HTTPException(status_code=401,
                                detail="Invalid token: malformed claims.")
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"],
            issuer="scopr",
            audience="scopr-resource",
            options={"require": ["exp", "iat", "iss", "aud", "sub", "owner", "scope", "token_version", "jti"]},
        )

        agent_id = payload["sub"]
        token_version = payload["token_version"]
        if (not isinstance(agent_id, str) or len(agent_id) > 128
                or not isinstance(payload.get("scope"), str)
                or len(payload["scope"]) > 128
                or not isinstance(payload.get("jti"), str)
                or len(payload["jti"]) > 128
                or isinstance(token_version, bool)
                or not isinstance(token_version, int)
                or (payload.get("contract_id") is not None
                    and not isinstance(payload["contract_id"], str))):
            record_auth_failure(request)
            raise HTTPException(status_code=401, detail="Invalid token: malformed claims.")

        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT status, token_version, pop_public_key FROM agents WHERE agent_id = ?", (agent_id,))
            agent = cursor.fetchone()

            if not agent or agent["status"] != "active":
                log_audit_event(
                    agent_id, "token_rejected", "Token presented for a revoked or unknown agent.",
                    outcome="denied", scope=payload.get("scope"),
                    details={"reason": "agent_revoked", "authenticated": False, "jti": payload.get("jti")},
                )
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Agent access revoked.")

            if agent["token_version"] != token_version:
                log_audit_event(
                    agent_id, "token_rejected", "Token version is obsolete.",
                    outcome="denied", scope=payload.get("scope"),
                    details={"reason": "token_version_obsolete", "authenticated": False, "jti": payload.get("jti")},
                )
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Token version obsolete.")

        # Round 9: endpoint scope check BEFORE PoP nonce burn and
        # contract budget spend. A scope-denied action never ran, so
        # it must not spend the job's budget (a leaked low-scope
        # contract token could burn max_actions on 403s). /oauth/verify
        # declares no required scope: each verified use spending
        # budget there is the documented, tested semantics.
        if required_scope is not None \
                and payload.get("scope") != required_scope:
            log_audit_event(
                agent_id, "resource_denied",
                "Insufficient scope for this action.",
                outcome="denied", scope=payload.get("scope"),
                details={"reason": "insufficient_scope",
                         "required_scope": required_scope})
            raise HTTPException(
                status_code=403,
                detail="Insufficient scope for this action.")

        # Proof-of-possession: if the agent has a registered key, the token
        # alone is not enough. Require a fresh Ed25519 signature over
        # METHOD\nPATH\nJTI\nTIMESTAMP\nNONCE from the private key.
        if agent["pop_public_key"]:
            cnf = payload.get("cnf") or {}
            try:
                _expected_jkt = pop_thumbprint(agent["pop_public_key"])
            except Exception:
                _expected_jkt = None  # corrupt stored key: fail closed
            if _expected_jkt is None or cnf.get("jkt") != _expected_jkt:
                log_audit_event(agent_id, "token_rejected", "Token not bound to agent PoP key.",
                                outcome="denied", scope=payload.get("scope"),
                                details={"reason": "pop_binding_mismatch", "authenticated": False, "jti": payload.get("jti")})
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Token not bound to proof-of-possession key.")
            sig_b64 = request.headers.get("x-scopr-pop")
            ts_raw = request.headers.get("x-scopr-pop-timestamp")
            nonce = request.headers.get("x-scopr-pop-nonce")
            if not sig_b64 or not ts_raw or not nonce or len(nonce) > 128 or len(sig_b64) > 256:
                log_audit_event(agent_id, "token_rejected", "Missing proof-of-possession signature.",
                                outcome="denied", scope=payload.get("scope"),
                                details={"reason": "pop_missing", "authenticated": False, "jti": payload.get("jti")})
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Proof-of-possession signature required.")
            try:
                ts = int(ts_raw)
            except ValueError:
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Invalid proof-of-possession timestamp.")
            now_epoch = int(time.time())
            if abs(now_epoch - ts) > POP_MAX_SKEW_SECONDS:
                log_audit_event(agent_id, "token_rejected", "Stale proof-of-possession signature.",
                                outcome="denied", scope=payload.get("scope"),
                                details={"reason": "pop_stale", "jti": payload.get("jti")})
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Proof-of-possession signature stale.")
            message = f"{request.method}\n{request.url.path}\n{payload['jti']}\n{ts}\n{nonce}".encode()
            try:
                Ed25519PublicKey.from_public_bytes(base64.b64decode(agent["pop_public_key"])).verify(
                    base64.b64decode(sig_b64, validate=True), message)
            except (InvalidSignature, Exception):
                log_audit_event(agent_id, "token_rejected", "Invalid proof-of-possession signature.",
                                outcome="denied", scope=payload.get("scope"),
                                details={"reason": "pop_invalid", "authenticated": False, "jti": payload.get("jti")})
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Invalid proof-of-possession signature.")
            # Atomic check-and-record in SQLite after verification:
            # concurrent replays (including in other worker processes)
            # cannot both pass, and an invalid signature never burns a
            # legitimate nonce. Expiry covers the proof's full freshness
            # window (ts may be up to POP_MAX_SKEW_SECONDS in the future).
            replay = False
            with get_db() as conn:
                conn.execute("DELETE FROM pop_nonces WHERE expires_at < ?",
                             (now_epoch,))
                try:
                    conn.execute(
                        "INSERT INTO pop_nonces (agent_id, nonce, expires_at)"
                        " VALUES (?, ?, ?)",
                        (agent_id, nonce, ts + POP_MAX_SKEW_SECONDS))
                    conn.commit()
                except sqlite3.IntegrityError:
                    conn.rollback()
                    replay = True
            if replay:
                log_audit_event(agent_id, "token_rejected", "Replayed proof-of-possession nonce.",
                                outcome="denied", scope=payload.get("scope"),
                                details={"reason": "pop_replay", "authenticated": False, "jti": payload.get("jti")})
                record_auth_failure(request, agent_id)
                raise HTTPException(status_code=401, detail="Scopr Guard: Proof-of-possession replay detected.")
        # Task contract: token is bound to one approved job with an action
        # budget. Each verified use spends one action; exhausted/expired/
        # revoked contracts stop the agent even if the token is unexpired.
        if payload.get("contract_id"):
            with get_db() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM task_contracts WHERE contract_id = ?",
                               (payload["contract_id"],))
                row = cursor.fetchone()
                contract = dict(row) if row else None
                try:
                    _cscopes = json.loads(contract["scopes"]) if contract else []
                except (ValueError, TypeError):
                    _cscopes = []
                if (not contract or contract["status"] != "active"
                        or contract["agent_id"] != agent_id
                        or payload.get("scope") not in _cscopes
                        or not _contract_numbers_ok(contract)
                        or contract["expires_at"] <= time.time()
                        or contract["contract_hash"] != payload.get("contract_hash")):
                    log_audit_event(agent_id, "token_rejected", "Task contract inactive or mismatched.",
                                    outcome="denied", scope=payload.get("scope"),
                                    details={"reason": "contract_inactive",
                                             "contract_id": payload["contract_id"]})
                    raise HTTPException(status_code=401, detail="Scopr Guard: Task contract inactive.")
                if contract["actions_used"] >= contract["max_actions"]:
                    log_audit_event(agent_id, "token_rejected", "Task contract action budget exhausted.",
                                    outcome="denied", scope=payload.get("scope"),
                                    details={"reason": "contract_budget_exhausted",
                                             "contract_id": payload["contract_id"]})
                    raise HTTPException(status_code=401, detail="Scopr Guard: Task contract budget exhausted.")
                # End the read snapshot before writing: upgrading a
                # deferred read txn under concurrency can BUSY_SNAPSHOT.
                conn.rollback()
                cursor.execute(
                    "UPDATE task_contracts SET actions_used = actions_used + 1"
                    " WHERE contract_id = ? AND status = 'active'"
                    " AND agent_id = ? AND contract_hash = ?"
                    " AND expires_at > ? AND actions_used < max_actions",
                    (payload["contract_id"], agent_id,
                     payload.get("contract_hash"), time.time()))
                if cursor.rowcount == 0:
                    conn.rollback()
                    log_audit_event(agent_id, "token_rejected", "Task contract action budget exhausted (race).",
                                    outcome="denied", scope=payload.get("scope"),
                                    details={"reason": "contract_budget_exhausted",
                                             "contract_id": payload["contract_id"]})
                    raise HTTPException(status_code=401, detail="Scopr Guard: Task contract budget exhausted.")
                conn.commit()

        # Final recheck narrows the revoke-during-verify window: a
        # revocation landing during PoP/budget work now still stops
        # this action instead of the next one.
        with get_db() as conn:
            row = conn.execute(
                "SELECT status, token_version FROM agents WHERE agent_id = ?",
                (agent_id,)).fetchone()
        if not row or row["status"] != "active" \
                or row["token_version"] != token_version:
            record_auth_failure(request, agent_id)
            raise HTTPException(status_code=401,
                                detail="Scopr Guard: Agent access revoked.")
        return payload
    except HTTPException:
        raise
    except jwt.ExpiredSignatureError:
        record_auth_failure(request)
        log_audit_event(
            "unknown", "token_rejected", "Expired token presented.",
            outcome="denied", details={"reason": "token_expired", "authenticated": False},
        )
        raise HTTPException(status_code=401, detail="Token has expired.")
    except jwt.InvalidTokenError as e:
        record_auth_failure(request)
        log_audit_event(
            "unknown", "token_rejected", "Invalid token presented.",
            outcome="denied", details={"reason": "invalid_token", "authenticated": False},
        )
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
    except (TypeError, ValueError):
        # Malformed claim shapes must be a 401, never a 500.
        record_auth_failure(request)
        log_audit_event(
            "unknown", "token_rejected", "Invalid token presented.",
            outcome="denied", details={"reason": "invalid_token", "authenticated": False},
        )
        raise HTTPException(status_code=401,
                            detail="Invalid token: malformed claims.")


@app.post("/oauth/verify")
def verify_agent_token(payload: dict = Depends(verify_active_token)):
    return {
        "status": "valid",
        "agent_id": payload["sub"],
        "granted_scope": payload["scope"],
        "token_version": payload["token_version"],
        "pop_verified": bool(
            (payload.get("cnf") if isinstance(payload.get("cnf"), dict)
             else {}).get("pop_required")),
    }


@app.post("/resource/github/commit")
def simulate_github_commit(
        payload: dict = Depends(_require_scope("github:repo:write"))):
    if payload["scope"] != "github:repo:write":
        log_audit_event(
            payload["sub"], "resource_denied", "Insufficient scope for github commit.",
            outcome="denied", scope=payload["scope"],
            details={"reason": "insufficient_scope", "required_scope": "github:repo:write"},
        )
        raise HTTPException(status_code=403, detail="Insufficient scope for this action.")

    log_audit_event(
        payload["sub"], "resource_accessed", "Successfully executed git commit via scoped token.",
        scope=payload["scope"], details={"jti": payload.get("jti")},
    )
    return {"status": "success", "message": "Action executed.", "executed_by_agent": payload["sub"]}
