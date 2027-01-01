# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Full-suite test 1 Jan 2027 regression tests."""
import os, time
os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")
import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("ft_a", "ft_b")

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

def _agent(aid, owner):
    r = client.post("/agents", json={"agent_id": aid, "owner_id": owner,
                                     "scopes": ["crm:read"]}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]

def test_claim_conflict_does_not_leak_other_owner_intent():
    sa = _agent("ft_a", "team-a"); sb = _agent("ft_b", "team-b")
    r = client.post("/claims", json={"agent_id": "ft_a",
                    "resource": "repo:o/r/main.py",
                    "intent": "secret migration plan", "mode": "write"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 201, r.text
    r = client.post("/claims", json={"agent_id": "ft_b",
                    "resource": "repo:o/r/main.py",
                    "intent": "edit", "mode": "write"},
                    headers={"X-Agent-Secret": sb})
    assert r.status_code == 409
    assert "secret migration plan" not in r.text
    assert "claim_id" not in r.text.split("conflicts")[1]

def test_heartbeat_cannot_squat_claim_forever():
    sa = _agent("ft_a", "team-a")
    r = client.post("/claims", json={"agent_id": "ft_a",
                    "resource": "repo:o/r/main.py", "intent": "edit",
                    "mode": "exclusive", "ttl_seconds": 86400},
                    headers={"X-Agent-Secret": sa})
    cid = r.json()["claim_id"]
    with main.get_db() as conn:  # age claim to 8 days
        conn.execute("UPDATE resource_claims SET created_at = ?,"
                     " expires_at = ? WHERE claim_id = ?",
                     (time.time() - 8 * 86400, time.time() + 3600, cid))
        conn.commit()
    r = client.post(f"/claims/{cid}/heartbeat",
                    params={"agent_id": "ft_a", "ttl_seconds": 86400},
                    headers={"X-Agent-Secret": sa})
    assert r.json()["status"] == "not_found_or_expired"

def test_receipt_v2_derived_key_and_legacy_verify():
    sa = _agent("ft_a", "team-a")
    r = client.post("/contracts", json={"agent_id": "ft_a",
                    "intent": "job", "scopes": ["crm:read"]}, headers=ADMIN)
    cid = r.json()["contract_id"]
    receipt = client.get(f"/contracts/{cid}/receipt", headers=ADMIN).json()
    assert "v2" in receipt["signature_scheme"]
    ok = client.post("/receipts/verify", json=receipt, headers=ADMIN)
    assert ok.json()["valid"] is True
    receipt["final_status"] = "completed"
    bad = client.post("/receipts/verify", json=receipt, headers=ADMIN)
    assert bad.json()["valid"] is False
