# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 5 (31 Dec 2026) regression tests."""
import os
os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")
import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main
from scopr.sdk.scopr_sdk import ScoprClient

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("r5t_a", "r5t_b")


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    with main.get_db() as conn:
        for aid in AGENTS:
            conn.execute("DELETE FROM verdicts WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM task_contracts WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM resource_claims WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM agent_scopes WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM agents WHERE agent_id = ?", (aid,))
        conn.commit()
    yield


def _agent(aid, owner):
    r = client.post("/agents", json={"agent_id": aid, "owner_id": owner,
                                     "scopes": ["crm:read"]}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _claim(aid, secret, resource, intent="edit file", mode=None):
    body = {"agent_id": aid, "resource": resource, "intent": intent}
    if mode:
        body["mode"] = mode
    return client.post("/claims", json=body, headers={"X-Agent-Secret": secret})


def test_parent_and_empty_claims_rejected():
    s = _agent("r5t_a", "owner_a")
    assert _claim("r5t_a", s, "repo:ownerx").status_code == 400
    for res in ("///", "repo:", ".."):
        assert _claim("r5t_a", s, res).status_code == 400


def test_spelling_bypasses_conflict():
    sa, sb = _agent("r5t_a", "owner_a"), _agent("r5t_b", "owner_b")
    assert _claim("r5t_a", sa, "repo:o/r/secret.py").status_code == 201
    for res in ("repo:o/r/\uff53\uff45\uff43\uff52\uff45\uff54.py",
                "repo:o/r/secret.py?download=1",
                "repo:o/r/secret.py#frag",
                "repo:o/r/secret.py:$DATA"):
        assert _claim("r5t_b", sb, res).status_code == 409, res


def test_read_mode_cannot_hide_write_intent():
    sa, sb = _agent("r5t_a", "owner_a"), _agent("r5t_b", "owner_b")
    assert _claim("r5t_a", sa, "repo:o/r/secret.py").status_code == 201
    assert _claim("r5t_b", sb, "repo:o/r/secret.py",
                  intent="delete secret.py", mode="read").status_code == 409
    assert _claim("r5t_b", sb, "repo:o/r/secret.py",
                  intent="review and erase secret.py").status_code == 409


def test_contract_optout_denied():
    s = _agent("r5t_a", "owner_a")
    c = client.post("/contracts", json={"agent_id": "r5t_a", "intent": "job",
                                        "scopes": ["crm:read"], "max_actions": 1},
                    headers=ADMIN)
    assert c.status_code == 201, c.text
    r = client.post("/oauth/token",
                    params={"agent_id": "r5t_a", "requested_scope": "crm:read"},
                    headers={"X-Agent-Secret": s})
    assert r.status_code == 403


def test_receipt_scheme_tamper_and_list_claims_normalised():
    sa = _agent("r5t_a", "owner_a")
    assert _claim("r5t_a", sa, "repo:o/r/secret.py").status_code == 201
    r = client.get("/claims", params={"resource": "REPO:o/r/SECRET.py "},
                   headers=ADMIN).json()
    assert len(r["active_claims"]) == 1
    c = client.post("/contracts", json={"agent_id": "r5t_a", "intent": "job",
                                        "scopes": ["crm:read"]},
                    headers=ADMIN).json()
    receipt = client.get(f"/contracts/{c['contract_id']}/receipt",
                         headers=ADMIN).json()
    receipt["signature_scheme"] = "none, trust me"
    v = client.post("/receipts/verify", json=receipt, headers=ADMIN).json()
    assert v["valid"] is False


def test_probe_spec_and_sdk_endpoint_validation():
    _agent("r5t_a", "owner_a")
    for limits in ({"verification": [{"type": "github_pr", "repo": "a/..", "number": 1}]},
                   {"verification": [{"type": "file_contains", "path": "/x", "contains": ""}]}):
        r = client.post("/contracts", json={"agent_id": "r5t_a", "intent": "x",
                                            "scopes": ["crm:read"], "limits": limits},
                        headers=ADMIN)
        assert r.status_code == 400
    sdk = ScoprClient("http://127.0.0.1:8000", agent_secret="s")
    with pytest.raises(ValueError):
        sdk.execute_action("r5t_a", "crm:read", "@evil.example/x")
