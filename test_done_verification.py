# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Agent Referee step 3: done claims verified against reality, not trusted."""
import os
os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main

client = TestClient(main.app)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    with main.get_db() as conn:
        conn.execute("DELETE FROM verdicts")
        conn.execute("DELETE FROM task_contracts")
        conn.execute("DELETE FROM agent_scopes WHERE agent_id='done_agent'")
        conn.execute("DELETE FROM agents WHERE agent_id='done_agent'")
        conn.commit()
    yield


def _setup(tmp_path):
    target = tmp_path / "report.txt"
    r = client.post("/agents", json={"agent_id": "done_agent", "owner_id": "o",
                                     "scopes": ["files:write"]}, headers=ADMIN)
    secret = r.json()["client_secret"]
    c = client.post("/contracts", json={
        "agent_id": "done_agent", "intent": "write the report",
        "scopes": ["files:write"],
        "limits": {"verification": [
            {"type": "file_exists", "path": str(target)},
            {"type": "file_contains", "path": str(target), "contains": "Q4 revenue"},
        ]}}, headers=ADMIN)
    return secret, c.json()["contract_id"], target


def test_false_done_claim_caught_then_verified(tmp_path):
    secret, cid, target = _setup(tmp_path)
    h = {"X-Agent-Secret": secret}
    # Agent lies: claims done, file does not exist.
    r = client.post(f"/contracts/{cid}/done-claim", params={"agent_id": "done_agent"}, headers=h)
    assert r.json()["verdict"] == "FALSE"
    # Partial: file exists, wrong content.
    target.write_text("hello")
    r = client.post(f"/contracts/{cid}/done-claim", params={"agent_id": "done_agent"}, headers=h)
    assert r.json()["verdict"] == "PARTIAL"
    # Real completion.
    target.write_text("Q4 revenue summary")
    r = client.post(f"/contracts/{cid}/done-claim", params={"agent_id": "done_agent"}, headers=h)
    assert r.json()["verdict"] == "VERIFIED"
    got = client.get(f"/contracts/{cid}", headers=ADMIN)
    assert got.json()["status"] == "completed"
