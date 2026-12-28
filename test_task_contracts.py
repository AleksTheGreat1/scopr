# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Agent Referee step 2: task contracts bind authority to one approved job."""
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
        conn.execute("DELETE FROM task_contracts")
        conn.execute("DELETE FROM agent_scopes WHERE agent_id='contract_agent'")
        conn.execute("DELETE FROM agents WHERE agent_id='contract_agent'")
        conn.commit()
    yield


def _setup(max_actions=2):
    r = client.post("/agents", json={"agent_id": "contract_agent", "owner_id": "o",
                                     "scopes": ["crm:read", "crm:delete"]}, headers=ADMIN)
    secret = r.json()["client_secret"]
    c = client.post("/contracts", json={"agent_id": "contract_agent",
                                        "intent": "summarise 2 customer records",
                                        "scopes": ["crm:read"], "limits": {"max_amount": 0},
                                        "max_actions": max_actions}, headers=ADMIN)
    assert c.status_code == 201, c.text
    return secret, c.json()["contract_id"]


def _token(secret, contract_id, scope="crm:read"):
    return client.post("/oauth/token", params={"agent_id": "contract_agent",
                                               "requested_scope": scope,
                                               "contract_id": contract_id},
                       headers={"X-Agent-Secret": secret})


def test_contract_scope_and_budget_enforced():
    secret, cid = _setup(max_actions=2)
    # Scope outside the contract is denied even though agent holds it.
    assert _token(secret, cid, scope="crm:delete").status_code == 403
    token = _token(secret, cid).json()["access_token"]
    h = {"Authorization": f"Bearer {token}"}
    assert client.post("/oauth/verify", headers=h).status_code == 200
    assert client.post("/oauth/verify", headers=h).status_code == 200
    r = client.post("/oauth/verify", headers=h)  # budget spent
    assert r.status_code == 401 and "budget" in r.json()["detail"]


def test_revoke_contract_kills_job_not_agent():
    secret, cid = _setup()
    token = _token(secret, cid).json()["access_token"]
    client.post(f"/contracts/{cid}/revoke", headers=ADMIN)
    r = client.post("/oauth/verify", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401
    # Agent itself still active: plain token still works.
    plain = client.post("/oauth/token", params={"agent_id": "contract_agent",
                                                "requested_scope": "crm:read"},
                        headers={"X-Agent-Secret": secret})
    assert plain.status_code == 200
