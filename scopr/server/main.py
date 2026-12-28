# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

from fastapi import FastAPI, HTTPException, Depends, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, APIKeyHeader
from pydantic import BaseModel, Field, field_validator
import sqlite3
import jwt
import datetime
import hashlib
import json
import os
import hmac
import secrets
import uuid
from dotenv import load_dotenv

load_dotenv()

VERSION = "0.3.1"
app = FastAPI(title="Scopr API", description="OAuth for AI Agents", version=VERSION)
security = HTTPBearer()

JWT_SECRET = os.getenv("SCOPR_JWT_SECRET")
ADMIN_KEY = os.getenv("SCOPR_ADMIN_KEY")
# Structured JSON audit lines go to stdout (for SIEM/log ingestion) as well
# as SQLite. Set SCOPR_AUDIT_STDOUT=false to silence the stdout stream.
AUDIT_STDOUT = os.getenv("SCOPR_AUDIT_STDOUT", "true").lower() not in ("0", "false", "no")

if not JWT_SECRET or not ADMIN_KEY:
    raise RuntimeError("FATAL: Both SCOPR_JWT_SECRET and SCOPR_ADMIN_KEY must be set.")

admin_key_header = APIKeyHeader(name="X-Admin-Key", auto_error=True)
agent_secret_header = APIKeyHeader(name="X-Agent-Secret", auto_error=True)


def verify_admin(api_key: str = Security(admin_key_header)):
    """Admin key: provisioning, scope grants, rotation, revocation only.

    Since v0.3.0 the admin key can no longer mint tokens. Minting requires
    the individual agent's own secret, so compromising one agent process
    cannot mint tokens for any other agent.
    """
    if not hmac.compare_digest(api_key, ADMIN_KEY):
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


# Compared against when an agent does not exist or has no secret yet, so
# minting failures take a similar code path either way.
_DUMMY_SECRET_HASH = hash_agent_secret("scopr-dummy-secret-for-timing-parity")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "scopr.db")


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _ensure_column(conn, table: str, column: str, definition: str):
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                token_version INTEGER NOT NULL DEFAULT 1,
                client_secret_hash TEXT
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
        # Migrate databases created by earlier versions in place.
        _ensure_column(conn, "agents", "client_secret_hash", "TEXT")
        _ensure_column(conn, "audit_logs", "event_id", "TEXT")
        _ensure_column(conn, "audit_logs", "outcome", "TEXT NOT NULL DEFAULT 'success'")
        _ensure_column(conn, "audit_logs", "scope", "TEXT")
        _ensure_column(conn, "audit_logs", "details", "TEXT")
        conn.commit()


init_db()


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
    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "agent_id": agent_id,
        "event_type": event_type,
        "outcome": outcome,
        "scope": scope,
        "description": description,
        "details": details or {},
    }
    if AUDIT_STDOUT:
        print(json.dumps(record, separators=(",", ":")), flush=True)
    try:
        with get_db() as conn:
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


class AgentCreate(BaseModel):
    agent_id: str = Field(..., min_length=1)
    owner_id: str = Field(..., min_length=1)
    scopes: list[str] = Field(default_factory=list)

    @field_validator("agent_id", "owner_id")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("scopes")
    @classmethod
    def clean_scopes(cls, scopes: list[str]) -> list[str]:
        cleaned = []
        for scope in scopes:
            scope = scope.strip()
            if not scope or any(char.isspace() for char in scope):
                raise ValueError("scopes must be non-empty and contain no spaces")
            if scope not in cleaned:
                cleaned.append(scope)
        return cleaned


class ScopeGrant(BaseModel):
    scope: str = Field(..., min_length=1)

    @field_validator("scope")
    @classmethod
    def clean_scope(cls, scope: str) -> str:
        scope = scope.strip()
        if not scope or any(char.isspace() for char in scope):
            raise ValueError("scope must be non-empty and contain no spaces")
        return scope


@app.get("/health")
def health():
    """Liveness probe for operators and companion tools (e.g. CyberGuard)."""
    return {"status": "ok", "service": "scopr", "version": VERSION}


@app.get("/agents/{agent_id}")
def get_agent(agent_id: str, admin_key: str = Depends(verify_admin)):
    """Agent status and granted scopes (admin only).

    Lets operators and companion tooling check whether an agent is active
    or revoked without touching the database. Never returns secret material.
    """
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT agent_id, owner_id, status, token_version FROM agents"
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
    }


@app.post("/agents", status_code=201)
def create_agent(agent: AgentCreate, admin_key: str = Depends(verify_admin)):
    """Provision a new agent and its initial scopes (admin only).

    Returns the agent's client secret exactly once. Only its hash is stored,
    so it cannot be recovered later — rotate it if it is lost or leaked.
    """
    client_secret = generate_agent_secret()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent.agent_id,))
        if cursor.fetchone():
            raise HTTPException(status_code=409, detail=f"Agent '{agent.agent_id}' already exists.")

        cursor.execute(
            "INSERT INTO agents (agent_id, owner_id, status, token_version, client_secret_hash)"
            " VALUES (?, ?, 'active', 1, ?)",
            (agent.agent_id, agent.owner_id, hash_agent_secret(client_secret)),
        )
        cursor.executemany(
            "INSERT INTO agent_scopes (agent_id, scope) VALUES (?, ?)",
            [(agent.agent_id, scope) for scope in agent.scopes],
        )
        conn.commit()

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
        "client_secret": client_secret,
        "client_secret_note": "Store this now — it is shown once and only its hash is kept.",
    }


@app.post("/agents/{agent_id}/scopes")
def grant_scope(agent_id: str, grant: ScopeGrant, admin_key: str = Depends(verify_admin)):
    """Grant an additional scope to an existing agent (admin only)."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Agent not found.")

        cursor.execute(
            "INSERT OR IGNORE INTO agent_scopes (agent_id, scope) VALUES (?, ?)",
            (agent_id, grant.scope),
        )
        added = cursor.rowcount > 0
        conn.commit()

    if added:
        log_audit_event(agent_id, "scope_granted", f"Granted scope: {grant.scope}", scope=grant.scope)
    return {"status": "success", "agent_id": agent_id, "scope": grant.scope, "added": added}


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
    agent_id: str,
    requested_scope: str,
    expires_in_minutes: int = 15,
    agent_secret: str = Security(agent_secret_header),
):
    """Mint a scoped token. Requires the agent's own secret (X-Agent-Secret).

    The global admin key deliberately cannot mint tokens: each agent can
    only ever authenticate as itself.
    """
    if expires_in_minutes > 60 or expires_in_minutes < 1:
        log_audit_event(
            agent_id, "token_denied", "Token lifetime outside 1-60 minutes.",
            outcome="denied", scope=requested_scope,
            details={"reason": "invalid_lifetime", "expires_in_minutes": expires_in_minutes},
        )
        raise HTTPException(status_code=400, detail="Token lifetime must be between 1 and 60 minutes.")

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT owner_id, status, token_version, client_secret_hash FROM agents WHERE agent_id = ?",
            (agent_id,),
        )
        agent = cursor.fetchone()

        stored_hash = agent["client_secret_hash"] if agent and agent["client_secret_hash"] else _DUMMY_SECRET_HASH
        secret_ok = hmac.compare_digest(hash_agent_secret(agent_secret), stored_hash)

        if not agent or not secret_ok:
            log_audit_event(
                agent_id, "token_denied", "Invalid agent credentials.",
                outcome="denied", scope=requested_scope,
                details={"reason": "invalid_agent_secret"},
            )
            raise HTTPException(status_code=403, detail="Invalid agent credentials.")

        if agent["status"] != "active":
            log_audit_event(
                agent_id, "token_denied", "Agent is revoked.",
                outcome="denied", scope=requested_scope,
                details={"reason": "agent_revoked"},
            )
            raise HTTPException(status_code=403, detail="Agent invalid or revoked.")

        cursor.execute("SELECT scope FROM agent_scopes WHERE agent_id = ? AND scope = ?", (agent_id, requested_scope))
        if not cursor.fetchone():
            log_audit_event(
                agent_id, "token_denied", f"Scope '{requested_scope}' not authorized for this agent.",
                outcome="denied", scope=requested_scope,
                details={"reason": "scope_not_authorized"},
            )
            raise HTTPException(status_code=403, detail=f"Scope '{requested_scope}' not authorized.")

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

    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
    log_audit_event(
        agent_id, "token_issued", f"Minted token for scope: {requested_scope}",
        scope=requested_scope,
        details={"jti": payload["jti"], "expires_in_minutes": expires_in_minutes},
    )

    return {"access_token": token, "token_type": "bearer", "expires_in": expires_in_minutes * 60}


@app.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str, admin_key: str = Depends(verify_admin)):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM agents WHERE agent_id = ?", (agent_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Agent not found.")

        cursor.execute(
            "UPDATE agents SET status = 'revoked', token_version = token_version + 1 WHERE agent_id = ?",
            (agent_id,),
        )
        conn.commit()

    log_audit_event(agent_id, "agent_revoked", "Agent revoked. Token version incremented.")
    return {"status": "success", "agent_id": agent_id, "message": "Agent permissions revoked immediately."}


def verify_active_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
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

        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT status, token_version FROM agents WHERE agent_id = ?", (agent_id,))
            agent = cursor.fetchone()

            if not agent or agent["status"] != "active":
                log_audit_event(
                    agent_id, "token_rejected", "Token presented for a revoked or unknown agent.",
                    outcome="denied", scope=payload.get("scope"),
                    details={"reason": "agent_revoked", "jti": payload.get("jti")},
                )
                raise HTTPException(status_code=401, detail="Scopr Guard: Agent access revoked.")

            if agent["token_version"] != token_version:
                log_audit_event(
                    agent_id, "token_rejected", "Token version is obsolete.",
                    outcome="denied", scope=payload.get("scope"),
                    details={"reason": "token_version_obsolete", "jti": payload.get("jti")},
                )
                raise HTTPException(status_code=401, detail="Scopr Guard: Token version obsolete.")

        return payload
    except jwt.ExpiredSignatureError:
        log_audit_event(
            "unknown", "token_rejected", "Expired token presented.",
            outcome="denied", details={"reason": "token_expired"},
        )
        raise HTTPException(status_code=401, detail="Token has expired.")
    except jwt.InvalidTokenError as e:
        log_audit_event(
            "unknown", "token_rejected", "Invalid token presented.",
            outcome="denied", details={"reason": "invalid_token"},
        )
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")


@app.post("/oauth/verify")
def verify_agent_token(payload: dict = Depends(verify_active_token)):
    return {
        "status": "valid",
        "agent_id": payload["sub"],
        "granted_scope": payload["scope"],
        "token_version": payload["token_version"],
    }


@app.post("/resource/github/commit")
def simulate_github_commit(payload: dict = Depends(verify_active_token)):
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
