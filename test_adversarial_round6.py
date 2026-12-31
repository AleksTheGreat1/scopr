# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 6 (31 Dec 2026) regression tests."""
import os
os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")
import concurrent.futures as cf
import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("r6t_a", "r6t_b", "r6t_done")


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    with main.get_db() as conn:
        for aid in AGENTS:
            for table in ("verdicts", "task_contracts", "resource_claims",
                          "agent_scopes", "agents"):
                conn.execute(f"DELETE FROM {table} WHERE agent_id = ?", (aid,))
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


def test_write_synonyms_cannot_hide_as_read():
    sa, sb = _agent("r6t_a", "oa"), _agent("r6t_b", "ob")
    assert _claim("r6t_a", sa, "repo:o/r/victim.py").status_code == 201
    for intent in ("review and update victim", "inspect then change it",
                   "audit and alter file", "read and rewrite it",
                   "review and shred it", "check and nuke it",
                   "review d e l e t e it", "review del3te it",
                   "review and empty the file"):
        r = _claim("r6t_b", sb, "repo:o/r/victim.py", intent=intent, mode="read")
        assert r.status_code == 409, intent


def test_homoglyph_resources_conflict():
    sa, sb = _agent("r6t_a", "oa"), _agent("r6t_b", "ob")
    assert _claim("r6t_a", sa, "repo:o/r/victim.py").status_code == 201
    for res in ("repo:o/r/vict\u0456m.py", "repo:o/r/victim.p\u0443",
                "repo:\u043e/r/victim.py",
                "repo:o/r/victim\u2215../victim.py"):
        assert _claim("r6t_b", sb, res).status_code == 409, res


def test_done_claim_cap_cannot_be_raced():
    sd = _agent("r6t_done", "od")
    r = client.post("/contracts", json={
        "agent_id": "r6t_done", "intent": "job", "scopes": ["crm:read"],
        "limits": {"verification": [{"type": "file_exists",
                                     "path": "/nonexistent-xyz"}]},
        "max_actions": 10, "ttl_seconds": 3600}, headers=ADMIN)
    cid = r.json()["contract_id"]

    def done(_):
        return client.post(f"/contracts/{cid}/done-claim?agent_id=r6t_done",
                           headers={"X-Agent-Secret": sd}).status_code

    with cf.ThreadPoolExecutor(30) as ex:
        codes = list(ex.map(done, range(80)))
    with main.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM verdicts WHERE contract_id = ?",
                         (cid,)).fetchone()[0]
    assert n <= 50
    assert codes.count(200) <= 50
