# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 7 (1 Jan 2027) regression tests.

Headline: unauthenticated callers must not be able to lock out or
frame a victim agent — per-agent rate buckets are charged only after
the secret is proven, auth-failure blocking is per-IP, claim
validation audit events require authentication, and unauthenticated
denials are marked authenticated=false for Tripwr.
"""
import os
import socket
from unittest.mock import patch

os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("r7t_victim", "r7t_receipt")


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    with main.get_db() as conn:
        for aid in AGENTS:
            for table in ("verdicts", "task_contracts", "resource_claims",
                          "agent_scopes", "agents"):
                conn.execute(f"DELETE FROM {table} WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM audit_logs WHERE agent_id = ?", (aid,))
        conn.commit()
    main._RATE_COUNTERS.clear()
    yield
    main._RATE_COUNTERS.clear()


def _agent(aid):
    r = client.post("/agents", json={"agent_id": aid, "owner_id": "o1",
                                     "scopes": ["crm:read"]}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _mint(aid, secret):
    return client.post("/oauth/token",
                       params={"agent_id": aid, "requested_scope": "crm:read"},
                       headers={"X-Agent-Secret": secret})


def test_unauthenticated_attempts_cannot_lock_out_victim(monkeypatch):
    monkeypatch.setenv("SCOPR_RATE_LIMIT_MINT_PER_AGENT_PER_MINUTE", "3")
    monkeypatch.setenv("SCOPR_RATE_LIMIT_AUTH_FAILURE_PER_AGENT_PER_MINUTE", "2")
    monkeypatch.setenv("SCOPR_RATE_LIMIT_AUTH_FAILURE_PER_IP_PER_MINUTE", "1000")
    secret = _agent("r7t_victim")
    for _ in range(5):
        assert _mint("r7t_victim", "wrong").status_code == 403
    assert _mint("r7t_victim", secret).status_code == 200


def test_unauthenticated_root_claim_does_not_poison_audit():
    _agent("r7t_victim")
    for _ in range(3):
        r = client.post("/claims",
                        json={"agent_id": "r7t_victim", "resource": "repo:o/r",
                              "intent": "edit", "mode": "write"},
                        headers={"X-Agent-Secret": "wrong"})
        assert r.status_code == 403
    with main.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM audit_logs"
                         " WHERE agent_id='r7t_victim'"
                         " AND event_type='claim_too_broad'").fetchone()[0]
    assert n == 0


def test_rate_counter_keys_capped_and_window_slides():
    for i in range(20000):
        main._rate_hit("mint", f"agent:attacker{i}", 300)
    assert len(main._RATE_COUNTERS) <= main._RATE_MAX_KEYS
    main._RATE_COUNTERS.clear()
    allowed = sum(main._rate_hit("mint", "agent:x", 10, now=119.9)[0]
                  for _ in range(10))
    allowed += sum(main._rate_hit("mint", "agent:x", 10, now=120.1)[0]
                   for _ in range(10))
    assert allowed == 10  # no boundary double-burst


def test_probe_blocks_cgnat_metadata_range():
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
              ("100.100.100.200", 80))]
    with patch.object(main.socket, "getaddrinfo", return_value=infos):
        with pytest.raises(PermissionError):
            main._resolve_probe_host("metadata.example", 80)


def test_fifo_probe_fails_closed_not_blocks(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    r = main._run_verification_check(
        {"type": "file_contains", "path": str(fifo), "contains": "done"})
    assert r["passed"] is False
    assert r["observed"] == "not a regular file"


def test_receipt_keeps_denied_evidence_and_flags_totals():
    secret = _agent("r7t_receipt")
    r = client.post("/contracts", json={
        "agent_id": "r7t_receipt", "intent": "job", "scopes": ["crm:read"],
        "limits": {"verification": [{"type": "file_exists",
                                     "path": "/nonexistent-r7"}]},
        "max_actions": 10, "ttl_seconds": 3600}, headers=ADMIN)
    cid = r.json()["contract_id"]
    client.post(f"/contracts/{cid}/done-claim?agent_id=r7t_receipt",
                headers={"X-Agent-Secret": secret})
    for i in range(60):
        rr = client.post("/claims",
                         json={"agent_id": "r7t_receipt",
                               "resource": f"repo:o/r/f{i}.py",
                               "intent": "edit", "mode": "write"},
                         headers={"X-Agent-Secret": secret})
        client.post(f"/claims/{rr.json()['claim_id']}/release"
                    "?agent_id=r7t_receipt",
                    headers={"X-Agent-Secret": secret})
    receipt = client.get(f"/contracts/{cid}/receipt", headers=ADMIN).json()
    types = [e["event_type"] for e in receipt["audit_events"]]
    assert "done_claim_false" in types
    assert receipt["audit_events_total"] >= len(types)
    assert receipt["audit_events_truncated"] is False


def test_oversized_audit_fields_truncated():
    client.post("/oauth/token",
                params={"agent_id": "r7t_victim",
                        "requested_scope": "x" * 5000},
                headers={"X-Agent-Secret": "wrong"})
    with main.get_db() as conn:
        row = conn.execute("SELECT MAX(LENGTH(scope)) FROM audit_logs"
                           " WHERE agent_id='r7t_victim'").fetchone()
    assert (row[0] or 0) <= 128


def test_sdk_rejects_endpoint_smuggling():
    from scopr.sdk.scopr_sdk import ScoprClient
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="s")
    for endpoint in ("/../agents/victim/revoke",
                     "/resource/%2e%2e/agents/victim/revoke",
                     "/oauth/verify?agent_id=victim", "/resource/x#frag"):
        with pytest.raises(ValueError):
            sdk.execute_action("a", "crm:read", endpoint)
