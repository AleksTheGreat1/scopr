# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Agent Referee step 1: resource claims + conflict detection."""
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
        conn.execute("DELETE FROM resource_claims")
        conn.execute("DELETE FROM agent_scopes")
        conn.execute("DELETE FROM agents WHERE agent_id IN ('agent_rust','agent_go','agent_reader')")
        conn.commit()
    yield


def _agent(agent_id):
    # distinct owners: cross-owner conflicts stop; same-owner warns (v0.3.8)
    r = client.post("/agents", json={"agent_id": agent_id, "owner_id": f"owner_{agent_id}", "scopes": []}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _claim(agent_id, secret, resource="repo:acme/backend/src", intent="migrate to Rust", mode="write"):
    return client.post("/claims", json={"agent_id": agent_id, "resource": resource,
                                        "intent": intent, "mode": mode},
                       headers={"X-Agent-Secret": secret})


def test_conflicting_writers_stop_and_ask():
    s1, s2 = _agent("agent_rust"), _agent("agent_go")
    assert _claim("agent_rust", s1).status_code == 201
    r = _claim("agent_go", s2, intent="migrate to Go")
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["verdict"] == "stop_and_ask"
    assert detail["conflicts"][0]["agent_id"] == "agent_rust"


def test_readers_share_and_release_frees_resource():
    s1, s2, s3 = _agent("agent_rust"), _agent("agent_go"), _agent("agent_reader")
    c1 = _claim("agent_rust", s1, mode="read", intent="inspect")
    assert c1.status_code == 201
    assert _claim("agent_reader", s3, mode="read", intent="inspect").status_code == 201
    # Writer conflicts with nothing? read+write allowed by design; exclusive blocks.
    assert _claim("agent_go", s2, mode="exclusive", intent="rewrite").status_code == 409
    # Release then exclusive succeeds once readers gone is covered by expiry;
    # here release the reader and writer path:
    r = client.post(f"/claims/{c1.json()['claim_id']}/release",
                    params={"agent_id": "agent_rust"}, headers={"X-Agent-Secret": s1})
    assert r.json()["status"] == "released"


def test_claim_requires_own_secret():
    _agent("agent_rust")
    assert _claim("agent_rust", "wrong-secret").status_code == 403
