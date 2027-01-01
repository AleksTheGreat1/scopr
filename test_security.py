# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import os
import tempfile
import sqlite3
import pytest
import jwt
import datetime
import json
from fastapi.testclient import TestClient

os.environ["SCOPR_JWT_SECRET"] = "super_secret_test_key_999_make_it_long_enough_for_hs256"
os.environ["SCOPR_ADMIN_KEY"] = "super_secure_admin_key_for_testing_purposes"
os.environ["SCOPR_AUDIT_STDOUT"] = "true"

import scopr.server.main as main
temp_db_fd, temp_db_path = tempfile.mkstemp(suffix=".db")
main.DB_FILE = temp_db_path

from scopr.server.main import app, JWT_SECRET, ADMIN_KEY
from scopr.sdk.scopr_sdk import ScoprClient

client = TestClient(app)
ADMIN_HEADERS = {"X-Admin-Key": ADMIN_KEY}
AGENT_A_SECRET = "agent-a-test-secret"
AGENT_B_SECRET = "agent-b-test-secret"
AGENT_A_HEADERS = {"X-Agent-Secret": AGENT_A_SECRET}
AGENT_B_HEADERS = {"X-Agent-Secret": AGENT_B_SECRET}

@pytest.fixture(autouse=True)
def setup_isolated_db():
    with sqlite3.connect(main.DB_FILE) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        cursor = conn.cursor()
        cursor.execute("DROP TABLE IF EXISTS audit_logs")
        cursor.execute("DROP TABLE IF EXISTS agent_scopes")
        cursor.execute("DROP TABLE IF EXISTS agents")

        cursor.execute("""
            CREATE TABLE agents (
                agent_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                status TEXT NOT NULL,
                token_version INTEGER NOT NULL DEFAULT 1,
                client_secret_hash TEXT,
                pop_public_key TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE agent_scopes (
                agent_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                PRIMARY KEY (agent_id, scope),
                FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
            )
        """)
        cursor.execute("""
            CREATE TABLE audit_logs (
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

        cursor.execute(
            "INSERT INTO agents (agent_id, owner_id, status, token_version, client_secret_hash) VALUES ('agent_A', 'owner_1', 'active', 1, ?)",
            (main.hash_agent_secret(AGENT_A_SECRET),),
        )
        cursor.execute("INSERT INTO agent_scopes (agent_id, scope) VALUES ('agent_A', 'github:repo:write')")

        cursor.execute(
            "INSERT INTO agents (agent_id, owner_id, status, token_version, client_secret_hash) VALUES ('agent_B', 'owner_1', 'active', 1, ?)",
            (main.hash_agent_secret(AGENT_B_SECRET),),
        )
        cursor.execute("INSERT INTO agent_scopes (agent_id, scope) VALUES ('agent_B', 'db:read')")

        conn.commit()

# --- HAPPY PATHS ---

def test_token_issuance_success():
    response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=AGENT_A_HEADERS)
    assert response.status_code == 200
    assert "access_token" in response.json()

def test_resource_access_success():
    token_response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=AGENT_A_HEADERS)
    valid_token = token_response.json()["access_token"]

    resource_response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {valid_token}"})
    assert resource_response.status_code == 200
    assert resource_response.json()["status"] == "success"

# --- ADVERSARIAL & AUTHORIZATION BOUNDARY ---

def test_admin_key_alone_cannot_mint():
    # v0.3.0: the global admin key is for provisioning/revocation only.
    # Minting requires the agent's own secret.
    response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=ADMIN_HEADERS)
    assert response.status_code in (401, 403)


def test_wrong_agent_secret_rejected():
    response = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers={"X-Agent-Secret": "not-the-secret"},
    )
    assert response.status_code == 403
    assert "Invalid agent credentials" in response.json()["detail"]


def test_cross_agent_secret_rejected():
    # Agent B's genuine secret must not mint tokens for agent A.
    response = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers=AGENT_B_HEADERS,
    )
    assert response.status_code == 403
    assert "Invalid agent credentials" in response.json()["detail"]

def test_scope_escalation_blocked():
    response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "system:admin:all"}, headers=AGENT_A_HEADERS)
    assert response.status_code == 403
    assert "not authorized" in response.json()["detail"]

def test_cross_agent_scope_blocked():
    response = client.post("/oauth/token", params={"agent_id": "agent_B", "requested_scope": "github:repo:write"}, headers=AGENT_B_HEADERS)
    assert response.status_code == 403
    assert "not authorized" in response.json()["detail"]

def test_invalid_jwt_signature():
    token_response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=AGENT_A_HEADERS)
    tampered_token = token_response.json()["access_token"][:-5] + "XXXXX"

    response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {tampered_token}"})
    assert response.status_code == 401
    assert "Invalid token" in response.json()["detail"]

def test_expired_token_rejected():
    now = datetime.datetime.now(datetime.timezone.utc)
    expired_payload = {
        "sub": "agent_A",
        "owner": "owner_1",
        "scope": "github:repo:write",
        "iss": "scopr",
        "aud": "scopr-resource",
        "jti": "dummy-expired-jti",
        "token_version": 1,
        "iat": now - datetime.timedelta(hours=2),
        "exp": now - datetime.timedelta(hours=1),
    }
    expired_token = jwt.encode(expired_payload, JWT_SECRET, algorithm="HS256")

    response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {expired_token}"})
    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()

def test_max_lifetime_enforced():
    response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write", "expires_in_minutes": 999}, headers=AGENT_A_HEADERS)
    assert response.status_code == 400
    assert "lifetime" in response.json()["detail"].lower()

def test_missing_jwt_claims_rejected():
    now = datetime.datetime.now(datetime.timezone.utc)
    bad_payload = {
        "sub": "agent_A",
        "scope": "github:repo:write",
        "iat": now,
        "exp": now + datetime.timedelta(minutes=15),
        "token_version": 1,
    }
    bad_token = jwt.encode(bad_payload, JWT_SECRET, algorithm="HS256")

    response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {bad_token}"})
    assert response.status_code == 401

# --- REVOCATION & TOKEN RESURRECTION ---

def test_revoked_agent_cannot_mint():
    client.post("/agents/agent_A/revoke", headers=ADMIN_HEADERS)
    response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=AGENT_A_HEADERS)
    assert response.status_code == 403
    assert "invalid or revoked" in response.json()["detail"]

def test_instant_revocation_existing_token():
    token_response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=AGENT_A_HEADERS)
    valid_token = token_response.json()["access_token"]

    client.post("/agents/agent_A/revoke", headers=ADMIN_HEADERS)

    response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {valid_token}"})
    assert response.status_code == 401
    assert "access revoked" in response.json()["detail"].lower()

def test_token_resurrection_blocked():
    token_response = client.post("/oauth/token", params={"agent_id": "agent_A", "requested_scope": "github:repo:write"}, headers=AGENT_A_HEADERS)
    v1_token = token_response.json()["access_token"]

    client.post("/agents/agent_A/revoke", headers=ADMIN_HEADERS)

    with sqlite3.connect(main.DB_FILE) as conn:
        conn.cursor().execute("UPDATE agents SET status = 'active' WHERE agent_id = 'agent_A'")
        conn.commit()

    response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {v1_token}"})
    assert response.status_code == 401
    assert "obsolete" in response.json()["detail"].lower()

# --- SDK RUNTIME GUARD DECORATOR ---

def test_sdk_runtime_guard_injection(monkeypatch):
    sdk = ScoprClient(agent_secret=AGENT_A_SECRET)
    # Reroute SDK HTTP calls through TestClient
    monkeypatch.setattr(sdk.session, "post", lambda url, **kwargs: client.post(url.replace("http://127.0.0.1:8000", ""), **{k: v for k, v in kwargs.items() if k not in ('timeout', 'allow_redirects')}))
    
    called = {}

    @sdk.protect(agent_id="agent_A", scope="github:repo:write")
    def tool_action(arg1, scopr_auth=None):
        called["arg1"] = arg1
        called["scopr_auth"] = scopr_auth
        return "success"

    res = tool_action("commit_files")
    assert res == "success"
    assert called["arg1"] == "commit_files"
    assert called["scopr_auth"]["agent_id"] == "agent_A"
    assert called["scopr_auth"]["granted_scope"] == "github:repo:write"

# --- AGENT PROVISIONING ---

def test_create_agent_and_mint():
    response = client.post(
        "/agents",
        json={"agent_id": "agent_C", "owner_id": "owner_1", "scopes": ["github:repo:read"]},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 201
    assert response.json()["scopes"] == ["github:repo:read"]
    client_secret = response.json()["client_secret"]
    assert client_secret

    # Only the hash is stored, never the secret itself.
    with sqlite3.connect(main.DB_FILE) as conn:
        stored = conn.execute(
            "SELECT client_secret_hash FROM agents WHERE agent_id = 'agent_C'"
        ).fetchone()[0]
    assert stored != client_secret
    assert stored == main.hash_agent_secret(client_secret)

    token_response = client.post(
        "/oauth/token",
        params={"agent_id": "agent_C", "requested_scope": "github:repo:read"},
        headers={"X-Agent-Secret": client_secret},
    )
    assert token_response.status_code == 200


def test_create_agent_duplicate_rejected():
    response = client.post(
        "/agents",
        json={"agent_id": "agent_A", "owner_id": "owner_1", "scopes": []},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 409


def test_create_agent_requires_admin_key():
    response = client.post(
        "/agents",
        json={"agent_id": "agent_D", "owner_id": "owner_1", "scopes": ["system:admin:all"]},
        headers={"X-Admin-Key": "wrong_key"},
    )
    assert response.status_code == 403


def test_grant_scope_to_existing_agent():
    response = client.post(
        "/agents/agent_B/scopes",
        json={"scope": "github:repo:write"},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200
    assert response.json()["added"] is True

    # Granting the same scope again is idempotent.
    again = client.post(
        "/agents/agent_B/scopes",
        json={"scope": "github:repo:write"},
        headers=ADMIN_HEADERS,
    )
    assert again.status_code == 200
    assert again.json()["added"] is False


def test_missing_scope_claim_rejected():
    now = datetime.datetime.now(datetime.timezone.utc)
    bad_payload = {
        "sub": "agent_A",
        "owner": "owner_1",
        "iss": "scopr",
        "aud": "scopr-resource",
        "jti": "dummy-no-scope-jti",
        "token_version": 1,
        "iat": now,
        "exp": now + datetime.timedelta(minutes=15),
    }
    bad_token = jwt.encode(bad_payload, JWT_SECRET, algorithm="HS256")

    response = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {bad_token}"})
    assert response.status_code == 401


# --- SECRET ROTATION, REACTIVATION & STRUCTURED AUDIT ---

def test_rotate_secret_invalidates_old_secret_and_tokens():
    token_response = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers=AGENT_A_HEADERS,
    )
    old_token = token_response.json()["access_token"]

    rotate = client.post("/agents/agent_A/rotate-secret", headers=ADMIN_HEADERS)
    assert rotate.status_code == 200
    new_secret = rotate.json()["client_secret"]
    assert new_secret and new_secret != AGENT_A_SECRET

    # Old secret can no longer mint.
    old_mint = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers=AGENT_A_HEADERS,
    )
    assert old_mint.status_code == 403

    # Tokens minted before rotation are dead too.
    resource = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {old_token}"})
    assert resource.status_code == 401

    # New secret mints fine.
    new_mint = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers={"X-Agent-Secret": new_secret},
    )
    assert new_mint.status_code == 200


def test_reactivate_keeps_old_tokens_dead():
    token_response = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers=AGENT_A_HEADERS,
    )
    old_token = token_response.json()["access_token"]

    client.post("/agents/agent_A/revoke", headers=ADMIN_HEADERS)
    reactivate = client.post("/agents/agent_A/reactivate", headers=ADMIN_HEADERS)
    assert reactivate.status_code == 200

    resource = client.post("/resource/github/commit", headers={"Authorization": f"Bearer {old_token}"})
    assert resource.status_code == 401

    # But the agent can mint fresh tokens again.
    fresh = client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers=AGENT_A_HEADERS,
    )
    assert fresh.status_code == 200


def test_structured_json_audit_events(capsys):
    # A denial and a success both land as structured JSON lines + DB rows.
    client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "system:admin:all"},
        headers=AGENT_A_HEADERS,
    )
    client.post(
        "/oauth/token",
        params={"agent_id": "agent_A", "requested_scope": "github:repo:write"},
        headers=AGENT_A_HEADERS,
    )

    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    events = [json.loads(line) for line in lines]
    denied = [e for e in events if e["event_type"] == "token_denied"]
    issued = [e for e in events if e["event_type"] == "token_issued"]
    assert denied and denied[-1]["outcome"] == "denied"
    assert denied[-1]["scope"] == "system:admin:all"
    assert denied[-1]["details"]["reason"] == "scope_not_authorized"
    assert issued and issued[-1]["outcome"] == "success"
    for event in events:
        assert event["event_id"] and event["timestamp"] and event["agent_id"]
        # Secrets and tokens never appear in the audit trail.
        assert AGENT_A_SECRET not in json.dumps(event)

    with sqlite3.connect(main.DB_FILE) as conn:
        rows = conn.execute(
            "SELECT event_type, outcome, scope, details FROM audit_logs WHERE agent_id = 'agent_A'"
        ).fetchall()
    assert any(r[0] == "token_denied" and r[1] == "denied" for r in rows)
    assert any(r[0] == "token_issued" and r[1] == "success" for r in rows)


def teardown_module(module):
    os.close(temp_db_fd)
    os.remove(temp_db_path)

# --- v0.3.1 OPERABILITY ---

def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "scopr"
    assert body["version"] == main.VERSION

def test_get_agent_status_admin_only():
    response = client.get("/agents/agent_A", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert body["agent_id"] == "agent_A"
    assert body["status"] == "active"
    assert body["scopes"] == ["github:repo:write"]
    assert "client_secret" not in body
    assert "client_secret_hash" not in body
    # No admin key / wrong admin key must not leak status.
    assert client.get("/agents/agent_A").status_code in (401, 403)
    assert client.get("/agents/agent_A",
                      headers={"X-Admin-Key": "wrong"}).status_code == 403

def test_get_unknown_agent_404():
    response = client.get("/agents/nope", headers=ADMIN_HEADERS)
    assert response.status_code == 404
