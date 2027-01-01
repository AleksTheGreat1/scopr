# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial marathon 2 (1 Jan 2027), Scopr only.

New angles beyond rounds 1-8 + marathon 1: gerund/noun intent forms,
duplicate JSON/query keys, NaN/Inf contract limits, corrupt contract
rows (substring scopes, 500s), probe-spec disclosure to the agent,
fd/empty-needle probe specs, port-0 and slow-DNS probes, sequential
probe worker exhaustion, mid-probe agent revocation, audit-detail
truncation, weak audit signing key, rate-table full-scan CPU, SDK
contract-cache cross-spend and base_url confusion, CLI config crashes,
extra-field smuggling, bidi scopes, overlapping claim listing.
"""
import json
import os
import subprocess
import sys
import threading
import time
from unittest.mock import patch

os.environ.setdefault("SCOPR_JWT_SECRET",
                      "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY",
                      "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main
from scopr.sdk.scopr_sdk import ScoprClient

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("m2_a", "m2_b")


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    with main.get_db() as conn:
        for aid in AGENTS:
            for table in ("verdicts", "task_contracts", "resource_claims",
                          "agent_scopes", "agents"):
                conn.execute(f"DELETE FROM {table} WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM audit_logs WHERE agent_id = ?", (aid,))
        conn.execute("DELETE FROM pop_nonces WHERE agent_id IN (?,?)", AGENTS)
    main._RATE_COUNTERS.clear()
    yield
    main._RATE_COUNTERS.clear()


def _agent(aid, scopes=("crm:read",)):
    r = client.post("/agents", json={"agent_id": aid, "owner_id": f"o_{aid}",
                                     "scopes": list(scopes)}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _claim(aid, secret, resource, intent="edit file", mode="write"):
    return client.post("/claims",
                       json={"agent_id": aid, "resource": resource,
                             "intent": intent, "mode": mode},
                       headers={"X-Agent-Secret": secret})


def _contract(aid="m2_a", limits=None, max_actions=100):
    r = client.post("/contracts",
                    json={"agent_id": aid, "intent": "job",
                          "scopes": ["crm:read"], "limits": limits or {},
                          "max_actions": max_actions},
                    headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["contract_id"]


# --- intent verb forms ---

@pytest.mark.parametrize("intent", [
    "review and deleting everything",
    "inspect while removing records",
    "review then writing over it",
    "audit and migrating the db",
    "review, updating config",
    "review the deletion",
    "inspect the removal plan",
    "review migration notes",
    "review and redeploying",
    "review and clobbering it",
    "review rm -rf /",
    "review %25252564elete everything",   # quadruple-encoded
    "review &amp;#100;elete everything",  # nested HTML entity
    "review and massdelete the rows",
])
def test_write_verb_forms_cannot_hide_in_read_intent(intent):
    assert main._has_write_intent(intent) is True
    assert main._infer_mode(intent) == "write"


def test_benign_intents_stay_read():
    for intent in ("inspect the code", "review the information",
                   "audit the emergency plan", "summarise nuclear codes",
                   "review the skill matrix"):
        assert main._infer_mode(intent) == "read", intent


def test_explicit_read_mode_upgraded_for_gerund_intent():
    sa = _agent("m2_a")
    r = _claim("m2_a", sa, "repo:o/r/x.py",
               intent="review and deleting everything", mode="read")
    assert r.status_code == 201 and r.json()["mode"] == "write"


def test_resource_confusable_aliases():
    sa, sb = _agent("m2_a"), _agent("m2_b")
    assert _claim("m2_a", sa, "repo:o/r/file.py").status_code == 201
    for alias in ("repo\ua789o/r/file.py", "repo\u2236o/r/file.py",
                  "repo:o/r\u2216file.py", "repo:o/r/file\u3002py",
                  "repo:o/r/f\u0130le.py"):
        assert _claim("m2_b", sb, alias).status_code == 409, alias


# --- parser differentials / fuzz ---

def test_duplicate_json_and_query_keys_rejected():
    sa = _agent("m2_a")
    r = client.post(
        "/claims",
        content=b'{"agent_id":"m2_a","agent_id":"m2_a",'
                b'"resource":"repo:o/r/d.py","intent":"edit","mode":"write"}',
        headers={"X-Agent-Secret": sa, "Content-Type": "application/json"})
    assert r.status_code == 422
    r = client.post("/oauth/token?agent_id=m2_a&agent_id=m2_a"
                    "&requested_scope=crm:read",
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 422


def test_extra_fields_and_bidi_scope_rejected():
    r = client.post("/agents",
                    json={"agent_id": "m2_a", "owner_id": "o",
                          "scopes": ["crm:read"], "status": "revoked"},
                    headers=ADMIN)
    assert r.status_code == 422
    r = client.post("/agents",
                    json={"agent_id": "m2_a", "owner_id": "o",
                          "scopes": ["crm\u202e:read"]}, headers=ADMIN)
    assert r.status_code == 422


def test_nonfinite_contract_limits_rejected_not_500():
    _agent("m2_a")
    for body in (b'{"agent_id":"m2_a","intent":"j","scopes":["crm:read"],'
                 b'"limits":{"x":NaN}}',
                 b'{"agent_id":"m2_a","intent":"j","scopes":["crm:read"],'
                 b'"limits":{"x":1e999}}'):
        r = client.post("/contracts", content=body,
                        headers={**ADMIN, "Content-Type": "application/json"})
        assert r.status_code == 400, r.text
    with main.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM task_contracts"
                         " WHERE agent_id='m2_a'").fetchone()[0]
    assert n == 0  # not created-but-reported-failed


def test_corrupt_contract_row_fails_closed_not_500():
    sa = _agent("m2_a")
    cid = _contract()
    with main.get_db() as conn:
        conn.execute("UPDATE task_contracts SET scopes=? WHERE contract_id=?",
                     ('"xxcrm:readxx"', cid))
    r = client.post("/oauth/token",
                    params={"agent_id": "m2_a", "requested_scope": "crm:read",
                            "contract_id": cid},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 403  # substring scopes no longer cover
    with main.get_db() as conn:
        conn.execute("UPDATE task_contracts SET scopes='not json'"
                     " WHERE contract_id=?", (cid,))
    assert client.post("/oauth/token",
                       params={"agent_id": "m2_a",
                               "requested_scope": "crm:read",
                               "contract_id": cid},
                       headers={"X-Agent-Secret": sa}).status_code == 403
    assert client.get(f"/contracts/{cid}", headers=ADMIN).status_code == 409
    assert client.get(f"/contracts/{cid}/receipt",
                      headers=ADMIN).status_code == 409


# --- probes ---

def test_probe_spec_not_disclosed_to_agent(tmp_path):
    sa = _agent("m2_a")
    target = tmp_path / "out.txt"
    cid = _contract(limits={"verification": [
        {"type": "file_contains", "path": str(target),
         "contains": "SECRET-ANSWER-42"}]})
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "m2_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 200
    assert "SECRET-ANSWER-42" not in r.text
    assert r.json()["checks"] == [
        {"type": "file_contains", "passed": False, "observed": "missing"}]


def test_probe_spec_type_validation(tmp_path):
    f = tmp_path / "f.txt"
    f.write_text("hello")
    assert main._run_verification_check(
        {"type": "file_exists", "path": 1})["passed"] is False
    assert main._run_verification_check(
        {"type": "file_contains", "path": str(f),
         "contains": ""})["passed"] is False
    assert main._run_verification_check(
        {"type": "github_pr", "repo": "../../user",
         "number": 1})["passed"] is False


def test_probe_port_zero_and_nat64_blocked():
    _agent("m2_a")
    r = client.post("/contracts",
                    json={"agent_id": "m2_a", "intent": "j",
                          "scopes": ["crm:read"],
                          "limits": {"verification": [
                              {"type": "http_status",
                               "url": "http://example.com:0/",
                               "equals": 200}]}},
                    headers=ADMIN)
    assert r.status_code == 400
    infos = [(10, 1, 6, "", ("64:ff9b::a9fe:a9fe", 80, 0, 0))]
    with patch.object(main.socket, "getaddrinfo", return_value=infos):
        with pytest.raises(PermissionError):
            main._resolve_probe_host("nat64.example", 80)


def test_slow_dns_bounded_by_probe_deadline():
    def slow_gai(*a, **k):
        time.sleep(2)
        return [(2, 1, 6, "", ("8.8.8.8", 80))]

    with patch.object(main.socket, "getaddrinfo", slow_gai):
        start = time.time()
        with pytest.raises(TimeoutError):
            main._probe_http("http://slow.example/", timeout=0.3)
        assert time.time() - start < 1.5


def test_done_claim_probes_run_concurrently(monkeypatch):
    sb = _agent("m2_b")
    monkeypatch.setattr(
        main, "_run_verification_check",
        lambda chk: (time.sleep(0.3),
                     {"type": chk["type"], "passed": True,
                      "observed": "ok"})[1])
    cid = _contract("m2_b", limits={"verification": [
        {"type": "file_exists", "path": "/tmp"}] * 10})
    start = time.time()
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "m2_b"},
                    headers={"X-Agent-Secret": sb})
    assert r.status_code == 200 and r.json()["verdict"] == "VERIFIED"
    assert time.time() - start < 2.0  # sequential was ~3s


def test_agent_revoked_mid_probe_does_not_complete(monkeypatch):
    sa = _agent("m2_a")
    cid = _contract(limits={"verification": [
        {"type": "file_exists", "path": "/tmp"}]})

    def revoke_then_pass(chk):
        client.post("/agents/m2_a/revoke", headers=ADMIN)
        return {"type": chk["type"], "passed": True, "observed": "exists"}

    monkeypatch.setattr(main, "_run_verification_check", revoke_then_pass)
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "m2_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 409
    assert client.get(f"/contracts/{cid}",
                      headers=ADMIN).json()["status"] == "active"


# --- audit / rate / config ---

def test_audit_deep_details_truncated():
    rec = main.log_audit_event(
        "m2_a", "test", "x",
        details={"a": {"b": {"c": {"d": ["A" * 5000]}}}})
    assert len(json.dumps(rec["details"])) < 200


def test_weak_audit_signing_key_refuses_startup(tmp_path):
    env = dict(os.environ, SCOPR_AUDIT_SIGNING_KEY="short",
               SCOPR_DB_PATH=str(tmp_path / "x.db"),
               SCOPR_AUDIT_STDOUT="false")
    r = subprocess.run([sys.executable, "-c", "import scopr.server.main"],
                       env=env, capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.abspath(__file__)))
    assert r.returncode != 0
    assert "SCOPR_AUDIT_SIGNING_KEY" in r.stderr


def test_rate_table_full_existing_key_stays_fast():
    now = time.time()
    window = int(now // 60)
    for i in range(main._RATE_MAX_KEYS):
        main._RATE_COUNTERS[("claims", f"ip:10.0.{i // 256}.{i % 256}")] = \
            (window, 1, False, 0)
    start = time.time()
    for _ in range(200):
        main._rate_hit("claims", "ip:10.0.0.1", 10 ** 9)
    assert time.time() - start < 0.5  # was ~0.1s+ of full-table scans
    # A new key still gets counted (eviction, not fail-open).
    main._rate_hit("claims", "ip:192.0.2.1", 1)
    allowed, _ = main._rate_hit("claims", "ip:192.0.2.1", 1)
    assert allowed is False


def test_list_claims_shows_overlapping():
    sa = _agent("m2_a")
    assert _claim("m2_a", sa, "repo:o/r/dir/file.py").status_code == 201
    parent = client.get("/claims", params={"resource": "repo:o/r/dir"},
                        headers=ADMIN).json()
    assert len(parent["active_claims"]) == 1
    child = client.get("/claims",
                       params={"resource": "repo:o/r/dir/file.py/sub"},
                       headers=ADMIN).json()
    assert len(child["active_claims"]) == 1


# --- SDK / CLI ---

def test_sdk_base_url_and_contract_cache():
    for bad in ("http://user:pass@127.0.0.1:8000",
                "http://expected@evil.example/",
                "http://127.0.0.1:8000/?x=1",
                "ftp://127.0.0.1/", "http://127.0.0.1:99999/"):
        with pytest.raises(ValueError):
            ScoprClient(base_url=bad, agent_secret="s")
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="s")
    sdk._cached_tokens[("m2_a", "crm:read", "contract-A")] = "TOKEN-A"
    # execute_action without contract must not reuse contract A's token.
    seen = {}

    class Resp:
        status_code = 200
        text = "{}"

        def json(self):
            return {"access_token": "FRESH", "ok": True}

    class Sess:
        def post(self, url, **kw):
            seen.setdefault("urls", []).append(url)
            seen["auth"] = kw.get("headers", {}).get("Authorization")
            return Resp()

    sdk.session = Sess()
    sdk.execute_action("m2_a", "crm:read", "/resource/x")
    assert seen["urls"][0].endswith("/oauth/token")  # minted fresh
    assert seen["auth"] == "Bearer FRESH"


def test_cli_bad_port_is_clean_error():
    env = dict(os.environ, SCOPR_PORT="abc")
    r = subprocess.run([sys.executable, "-m", "scopr.cli"], env=env,
                       capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.abspath(__file__)))
    assert r.returncode == 2
    assert "Traceback" not in r.stderr
    assert "SCOPR_PORT" in r.stderr


def test_concurrent_revoke_vs_claim_no_revoked_holder():
    sa = _agent("m2_a")
    results = []

    def claim(i):
        c = TestClient(main.app, raise_server_exceptions=False)
        results.append(c.post(
            "/claims",
            json={"agent_id": "m2_a", "resource": f"repo:o/r/rv{i}.py",
                  "intent": "edit", "mode": "write"},
            headers={"X-Agent-Secret": sa}).status_code)

    threads = [threading.Thread(target=claim, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    client.post("/agents/m2_a/revoke", headers=ADMIN)
    for t in threads:
        t.join()
    with main.get_db() as conn:
        active = conn.execute(
            "SELECT COUNT(*) FROM resource_claims"
            " WHERE agent_id='m2_a' AND status='active'").fetchone()[0]
    assert active == 0  # revoke frees claims granted before it, too
