# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial marathon (1 Jan 2027) regression tests.

New attack surface beyond rounds 1-8: intent-verb encoding/homoglyph
bypasses, resource namespace aliases, lone-surrogate 500s, unbounded
request bodies, rate-limiter cap fail-open, revoked agents' claims
still blocking, SDK redirect secret leakage, PoP audit flooding,
corrupt contract rows, expiry-during-probe, heartbeat expiry lies,
weak/shared server keys, and concurrency/load races.
"""
import os
import random
import subprocess
import sys
import threading
import time
from collections import Counter

os.environ.setdefault("SCOPR_JWT_SECRET",
                      "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY",
                      "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main
from scopr.sdk.scopr_sdk import ScoprClient, generate_pop_keypair

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("m27_a", "m27_b", "m27_pop")


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    with main.get_db() as conn:
        for aid in AGENTS:
            for table in ("verdicts", "task_contracts", "resource_claims",
                          "agent_scopes", "agents"):
                conn.execute(f"DELETE FROM {table} WHERE agent_id = ?", (aid,))
            conn.execute("DELETE FROM audit_logs WHERE agent_id = ?", (aid,))
        conn.execute("DELETE FROM pop_nonces WHERE agent_id IN (?,?,?)", AGENTS)
        conn.commit()
    main._RATE_COUNTERS.clear()
    yield
    main._RATE_COUNTERS.clear()


def _agent(aid, owner=None, scopes=("crm:read",), pop=None):
    body = {"agent_id": aid, "owner_id": owner or f"owner_{aid}",
            "scopes": list(scopes)}
    if pop:
        body["pop_public_key"] = pop
    r = client.post("/agents", json=body, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _claim(aid, secret, resource, intent="edit file", mode="write"):
    return client.post("/claims",
                       json={"agent_id": aid, "resource": resource,
                             "intent": intent, "mode": mode},
                       headers={"X-Agent-Secret": secret})


# --- intent / resource canonicalisation bypasses ---

@pytest.mark.parametrize("intent", [
    "review and d\u0435lete everything",      # Cyrillic homoglyph
    "review thenDelete everything",           # camelCase compound
    "review %64elete everything",             # URL-encoded verb
    "review &#100;elete everything",          # HTML entity
    r"review \u0064elete everything",         # literal unicode escape
    "review d\u00e9l\u00e8te everything",     # accented
    "review de-lete everything",              # separator-joined
    "review and obliterate everything",       # synonym
    "inspect and exfiltrate the data",        # synonym
])
def test_intent_encoding_cannot_hide_write_verb(intent):
    assert main._has_write_intent(intent) is True
    assert main._infer_mode(intent) == "write"


def test_benign_read_intents_stay_read():
    assert main._infer_mode("inspect the code") == "read"
    assert main._infer_mode("summarise the records") == "read"


def test_resource_namespace_alias_conflicts():
    sa, sb = _agent("m27_a"), _agent("m27_b")
    assert _claim("m27_a", sa, "repo:o/r/file.py").status_code == 201
    # Slash form of the same namespace must not mint a parallel claim.
    assert _claim("m27_b", sb, "repo/o/r/file.py").status_code == 409
    # Slash confusable + ancestor/descendant overlap still referee'd.
    assert _claim("m27_b", sb, "repo:o/r\u2571file.py").status_code == 409
    assert _claim("m27_b", sb, "repo:o/r").status_code in (400, 409)


def test_quadruple_encoded_traversal_normalised():
    assert main._normalize_resource(
        "repo:o/r/%2525252e%2525252e/secret") == "repo:o/secret"


# --- fuzz: surrogates, bodies, types ---

def test_lone_surrogates_rejected_not_500():
    sa = _agent("m27_a")
    cases = [
        ("/claims",
         b'{"agent_id":"m27_a","resource":"repo:o/r/x.py",'
         b'"intent":"edit \\ud800","mode":"write"}',
         {"X-Agent-Secret": sa}),
        ("/contracts",
         b'{"agent_id":"m27_a","intent":"job \\ud800",'
         b'"scopes":["crm:read"],"limits":{}}', ADMIN),
        ("/agents",
         b'{"agent_id":"m27_b","owner_id":"o","scopes":["a\\ud800b"]}',
         ADMIN),
    ]
    for path, body, headers in cases:
        r = client.post(path, content=body,
                        headers={**headers, "Content-Type": "application/json"})
        assert r.status_code in (400, 422), (path, r.status_code, r.text)


def test_oversized_body_rejected_before_auth():
    r = client.post("/claims",
                    content=b'{"agent_id":"m27_a","resource":"'
                            + b"x" * 200000 + b'","intent":"y"}',
                    headers={"X-Agent-Secret": "wrong",
                             "Content-Type": "application/json"})
    assert r.status_code == 413


def test_contract_type_and_probe_fuzz():
    _agent("m27_a")
    base = {"agent_id": "m27_a", "intent": "job", "scopes": ["crm:read"]}
    assert client.post("/contracts", json={**base, "max_actions": True},
                       headers=ADMIN).status_code == 422
    deep = {}
    node = deep
    for _ in range(40):
        node["x"] = {}
        node = node["x"]
    assert client.post("/contracts", json={**base, "limits": deep},
                       headers=ADMIN).status_code == 400
    for url in ("http://example.com:99999/", "http://example.com:abc/",
                "http://user:pass@example.com/", "http://exa mple.com/"):
        r = client.post("/contracts", json={
            **base, "limits": {"verification": [
                {"type": "http_status", "url": url}]}}, headers=ADMIN)
        assert r.status_code == 400, url
    # Control characters in a granted scope are rejected.
    assert client.post("/agents/m27_a/scopes",
                       json={"scope": "evil\x1b[31m:read"},
                       headers=ADMIN).status_code == 422


def test_random_fuzz_never_500():
    sa = _agent("m27_a")
    rng = random.Random(20270101)
    values = [None, True, 0, -1, 1.5, "", "x" * 600, [], {}, ["crm:read"],
              {"a": [1, 2]}, "repo:o/r/f.py", "\x00\x1b", "d\u0435lete"]
    for _ in range(60):
        body = {k: rng.choice(values) for k in
                ("agent_id", "resource", "intent", "mode", "ttl_seconds")}
        body["agent_id"] = "m27_a"
        r = client.post("/claims", json=body,
                        headers={"X-Agent-Secret": sa})
        assert r.status_code < 500, (body, r.text)
        body = {k: rng.choice(values) for k in
                ("agent_id", "intent", "scopes", "limits",
                 "max_actions", "ttl_seconds")}
        body["agent_id"] = "m27_a"
        r = client.post("/contracts", json=body, headers=ADMIN)
        assert r.status_code < 500, (body, r.text)


def test_huge_credentials_and_token_rejected_cheaply():
    _agent("m27_a")
    assert client.post("/oauth/verify", headers={
        "Authorization": "Bearer " + "a." * 10000}).status_code == 401
    assert client.post("/oauth/token",
                       params={"agent_id": "m27_a",
                               "requested_scope": "crm:read"},
                       headers={"X-Agent-Secret": "z" * 5000}
                       ).status_code == 403
    assert client.get("/agents/m27_a",
                      headers={"X-Admin-Key": "z" * 5000}).status_code == 403


def test_receipt_verify_malformed_not_500():
    deep = b'{"x":' + b"[" * 200 + b"]" * 200 + \
           b',"signature":"x","signature_scheme":"bad"}'
    r = client.post("/receipts/verify", content=deep,
                    headers={**ADMIN, "Content-Type": "application/json"})
    # Round 9: middleware bounds JSON depth at 100 pre-parse, so a
    # depth-200 body is now 422 at the edge instead of reaching the
    # handler's own depth check (200/valid:false). Still never 500.
    assert r.status_code == 422


# --- rate limiter / audit flood / revocation ---

def test_rate_counter_cap_does_not_fail_open():
    for i in range(main._RATE_MAX_KEYS):
        main._rate_hit("auth_failure", f"agent:attacker{i}@1.2.3.4", 120)
    allowed = [main._rate_hit("mint", "ip:9.9.9.9", 2)[0] for _ in range(5)]
    assert allowed[:2] == [True, True]
    assert allowed[-1] is False
    assert len(main._RATE_COUNTERS) <= main._RATE_MAX_KEYS


def test_revoked_agent_claims_are_freed():
    sa, sb = _agent("m27_a"), _agent("m27_b")
    assert _claim("m27_a", sa, "repo:o/r/block.py").status_code == 201
    assert _claim("m27_b", sb, "repo:o/r/block.py").status_code == 409
    assert client.post("/agents/m27_a/revoke", headers=ADMIN).status_code == 200
    assert _claim("m27_b", sb, "repo:o/r/block.py").status_code == 201


def test_pop_failures_count_toward_auth_failure_limit(monkeypatch):
    monkeypatch.setenv("SCOPR_RATE_LIMIT_AUTH_FAILURE_PER_IP_PER_MINUTE", "3")
    _priv, pub = generate_pop_keypair()
    secret = _agent("m27_pop", pop=pub)
    token = client.post("/oauth/token",
                        params={"agent_id": "m27_pop",
                                "requested_scope": "crm:read"},
                        headers={"X-Agent-Secret": secret}
                        ).json()["access_token"]
    codes = [client.post("/oauth/verify",
                         headers={"Authorization": f"Bearer {token}"}
                         ).status_code for _ in range(6)]
    assert 429 in codes, codes


def test_invalid_admin_key_is_audited():
    assert client.get("/agents/m27_a",
                      headers={"X-Admin-Key": "wrong-key-wrong-key"}
                      ).status_code == 403
    with main.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM audit_logs"
                         " WHERE event_type='admin_auth_failed'").fetchone()[0]
    assert n >= 1


def test_scope_grant_total_capped():
    _agent("m27_a")
    with main.get_db() as conn:
        conn.executemany("INSERT OR IGNORE INTO agent_scopes VALUES ('m27_a', ?)",
                         [(f"s{i}:read",) for i in range(200)])
        conn.commit()
    assert client.post("/agents/m27_a/scopes", json={"scope": "new:read"},
                       headers=ADMIN).status_code == 409


# --- contracts: corruption, expiry-during-probe, heartbeat ---

def _contract(aid="m27_a", **kw):
    body = {"agent_id": aid, "intent": "job", "scopes": ["crm:read"],
            "limits": {"verification": [
                {"type": "file_exists", "path": "/tmp"}]},
            "max_actions": 10, "ttl_seconds": 3600}
    body.update(kw)
    r = client.post("/contracts", json=body, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["contract_id"]


def test_corrupt_contract_limits_fail_closed_not_500():
    sa = _agent("m27_a")
    cid = _contract()
    with main.get_db() as conn:
        conn.execute("UPDATE task_contracts SET limits='[]' WHERE contract_id=?",
                     (cid,))
        conn.commit()
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "m27_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 409


def test_contract_expiring_during_probe_does_not_complete(monkeypatch):
    sa = _agent("m27_a")
    cid = _contract()

    def slow(check):
        with main.get_db() as conn:
            conn.execute("UPDATE task_contracts SET expires_at=?"
                         " WHERE contract_id=?", (time.time() - 1, cid))
            conn.commit()
        return {**check, "passed": True, "observed": "exists"}

    monkeypatch.setattr(main, "_run_verification_check", slow)
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "m27_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 409
    with main.get_db() as conn:
        status = conn.execute("SELECT status FROM task_contracts"
                              " WHERE contract_id=?", (cid,)).fetchone()[0]
    assert status == "active"  # expired, not completed


def test_heartbeat_reports_capped_expiry():
    sa = _agent("m27_a")
    claim = _claim("m27_a", sa, "repo:o/r/h.py").json()
    with main.get_db() as conn:
        conn.execute("UPDATE resource_claims SET created_at=?"
                     " WHERE claim_id=?",
                     (time.time() - 604700, claim["claim_id"]))
        conn.commit()
    r = client.post(f"/claims/{claim['claim_id']}/heartbeat",
                    params={"agent_id": "m27_a", "ttl_seconds": 86400},
                    headers={"X-Agent-Secret": sa})
    assert r.json()["status"] == "renewed"
    assert r.json()["expires_at"] < time.time() + 3600


# --- SDK / config / health ---

def test_sdk_never_follows_redirects_with_secrets():
    sdk = ScoprClient(base_url="http://example.invalid", agent_secret="s")
    seen = {}

    class Resp:
        status_code = 307
        text = "redir"

        def json(self):
            return {"detail": "redir"}

    class Sess:
        def post(self, url, **kw):
            seen.update(kw)
            return Resp()

    sdk.session = Sess()
    with pytest.raises(PermissionError):
        sdk.get_token("m27_a", "crm:read")
    assert seen.get("allow_redirects") is False
    for endpoint in ("/resource/%5c..%5cagents/x/revoke",
                     "/resource/%0aInjected", "/resource/%20x"):
        with pytest.raises(ValueError):
            sdk.execute_action("m27_a", "crm:read", endpoint)


def test_weak_or_shared_server_keys_refuse_startup(tmp_path):
    env = dict(os.environ, SCOPR_JWT_SECRET="a", SCOPR_ADMIN_KEY="a",
               SCOPR_DB_PATH=str(tmp_path / "x.db"),
               SCOPR_AUDIT_STDOUT="false")
    r = subprocess.run([sys.executable, "-c", "import scopr.server.main"],
                       env=env, capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.abspath(__file__)))
    assert r.returncode != 0
    assert "must differ" in r.stderr or ">=32" in r.stderr


def test_health_reports_corrupt_db(tmp_path):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not sqlite" * 100)
    original = main.DB_FILE
    try:
        main.DB_FILE = str(bad)
        assert client.get("/health").status_code == 503
    finally:
        main.DB_FILE = original


# --- concurrency / load ---

def test_concurrent_contract_budget_exact():
    sa = _agent("m27_a")
    cid = _contract(max_actions=5, limits={})
    token = client.post("/oauth/token",
                        params={"agent_id": "m27_a",
                                "requested_scope": "crm:read",
                                "contract_id": cid},
                        headers={"X-Agent-Secret": sa}).json()["access_token"]
    codes = []

    def verify():
        c = TestClient(main.app, raise_server_exceptions=False)
        codes.append(c.post("/oauth/verify",
                            headers={"Authorization": f"Bearer {token}"}
                            ).status_code)

    threads = [threading.Thread(target=verify) for _ in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert Counter(codes) == Counter({200: 5, 401: 25})


def test_concurrent_conflicting_claims_one_owner_wins():
    sa, sb = _agent("m27_a"), _agent("m27_b")
    results = []

    def claim(i):
        aid, secret = ("m27_a", sa) if i % 2 == 0 else ("m27_b", sb)
        c = TestClient(main.app, raise_server_exceptions=False)
        r = c.post("/claims",
                   json={"agent_id": aid, "resource": "repo:o/r/race.py",
                         "intent": f"edit {i}", "mode": "write"},
                   headers={"X-Agent-Secret": secret})
        results.append((aid, r.status_code))

    threads = [threading.Thread(target=claim, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(code in (201, 409) for _aid, code in results)
    winners = {aid for aid, code in results if code == 201}
    assert len(winners) == 1


def test_claim_load_distinct_resources():
    sa = _agent("m27_a")
    start = time.time()
    for i in range(50):
        r = _claim("m27_a", sa, f"repo:o/r/load{i}.py")
        assert r.status_code == 201, r.text
    assert time.time() - start < 20
