# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Load/recovery marathon (1 Jan 2027), Scopr + SDK/MCP/CLI integration.

Angles: sustained flood mixes, DB lock/corruption/WAL-era recovery,
restart persistence (claims/contracts/revokes), clock skew, huge
query/pagination-style payloads, concurrent admin ops, probe
concurrency exhaustion, SDK retry/timeout misuse.
"""
import asyncio
import concurrent.futures as cf
import inspect
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time

os.environ.setdefault("SCOPR_JWT_SECRET",
                      "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY",
                      "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import pytest
from fastapi.testclient import TestClient
import scopr.server.main as main
from scopr.sdk.scopr_sdk import ScoprClient, generate_pop_keypair
from scopr.integrations.mcp_guard import McpGuard

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("lr_a", "lr_b")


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
        conn.execute("DELETE FROM resource_claims WHERE agent_id LIKE 'lrbulk%'")
        conn.execute("DELETE FROM agents WHERE agent_id LIKE 'lrbulk%'")
    main._RATE_COUNTERS.clear()
    yield
    main._RATE_COUNTERS.clear()


def _agent(aid, scopes=("crm:read",)):
    r = client.post("/agents", json={"agent_id": aid, "owner_id": f"o_{aid}",
                                     "scopes": list(scopes)}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _contract(aid="lr_a", checks=None, **kw):
    body = {"agent_id": aid, "intent": "job", "scopes": ["crm:read"],
            "limits": {"verification": checks or
                       [{"type": "file_exists", "path": "/tmp"}]},
            "max_actions": 100, "ttl_seconds": 3600}
    body.update(kw)
    r = client.post("/contracts", json=body, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["contract_id"]


def _mint(aid, secret, contract_id=None):
    params = {"agent_id": aid, "requested_scope": "crm:read"}
    if contract_id:
        params["contract_id"] = contract_id
    return client.post("/oauth/token", params=params,
                       headers={"X-Agent-Secret": secret})


# --- clock skew / rate limiter -------------------------------------------

def test_rate_limiter_survives_backwards_clock_step():
    # Hits in a window, then wall clock steps back an hour: the old
    # limiter read the future-window entry as 0 and stopped limiting.
    now = time.time()
    for _ in range(3):
        assert main._rate_hit("mint", "agent:lr_clock", 3, now=now)[0]
    allowed = [main._rate_hit("mint", "agent:lr_clock", 3, now=now - 3600)[0]
               for _ in range(5)]
    assert allowed == [False] * 5


def test_rate_table_full_rotating_keys_stays_fast():
    window = int(time.monotonic() // 60)
    for i in range(main._RATE_MAX_KEYS):
        main._RATE_COUNTERS[("claims", f"ip:10.1.{i // 256}.{i % 256}")] = \
            (window, 1, False, 0)
    start = time.time()
    for i in range(200):  # rotating fresh keys at a full table
        main._rate_hit("auth_failure", f"agent:rot{i}@1.2.3.4", 300)
    assert time.time() - start < 0.5  # was ~0.1s+ of prune scans
    assert len(main._RATE_COUNTERS) <= main._RATE_MAX_KEYS


# --- DB lock / audit resilience ------------------------------------------

def test_broken_audit_stdout_does_not_500_committed_claim(monkeypatch):
    sa = _agent("lr_a")
    monkeypatch.setenv("SCOPR_AUDIT_STDOUT", "true")

    def boom(*a, **k):
        raise BrokenPipeError("log consumer died")
    monkeypatch.setattr("builtins.print", boom)
    r = client.post("/claims", json={
        "agent_id": "lr_a", "resource": "repo:o/r/pipe.py",
        "intent": "edit", "mode": "write"},
        headers={"X-Agent-Secret": sa})
    assert r.status_code == 201, r.text


def test_audit_insert_does_not_stall_requests_under_db_lock():
    sa = _agent("lr_a")
    lock = sqlite3.connect(main.DB_FILE)
    lock.execute("BEGIN IMMEDIATE")
    lock.execute("UPDATE agents SET owner_id = owner_id WHERE agent_id='lr_a'")
    try:
        start = time.time()
        r = _mint("lr_a", sa)
        elapsed = time.time() - start
    finally:
        lock.rollback()
        lock.close()
    assert r.status_code == 200, r.text
    assert elapsed < 2.0  # was 5.01s (full busy_timeout in audit insert)


def test_db_lock_is_503_with_retry_after_not_500(monkeypatch):
    sa = _agent("lr_a")
    real_get_db = main.get_db
    monkeypatch.setattr(
        main, "get_db",
        lambda busy_timeout_ms=200: real_get_db(busy_timeout_ms=busy_timeout_ms))
    lock = sqlite3.connect(main.DB_FILE)
    lock.execute("BEGIN IMMEDIATE")
    lock.execute("UPDATE agents SET owner_id = owner_id WHERE agent_id='lr_a'")
    try:
        r = client.post("/claims", json={
            "agent_id": "lr_a", "resource": "repo:o/r/locked.py",
            "intent": "edit", "mode": "write"},
            headers={"X-Agent-Secret": sa})
        r2 = client.post("/agents/lr_a/revoke", headers=ADMIN)
    finally:
        lock.rollback()
        lock.close()
    assert r.status_code == 503 and r.headers.get("Retry-After")
    assert r2.status_code == 503 and r2.headers.get("Retry-After")


# --- corrupt rows fail closed, never 500 / never forever ------------------

def test_corrupt_contract_numbers_fail_closed_not_500():
    sa = _agent("lr_a")
    cid = _contract()
    with main.get_db() as conn:
        conn.execute("UPDATE task_contracts SET expires_at='never',"
                     " actions_used='lots', max_actions='many'"
                     " WHERE contract_id=?", (cid,))
        conn.commit()
    assert _mint("lr_a", sa, cid).status_code == 403
    assert client.post(f"/contracts/{cid}/done-claim",
                       params={"agent_id": "lr_a"},
                       headers={"X-Agent-Secret": sa}).status_code == 409
    assert client.get(f"/contracts/{cid}/receipt",
                      headers=ADMIN).status_code == 409
    # Plain mint must not be blocked by the corrupt "active forever"
    # contract (SQLite TEXT > REAL), nor crash.
    assert _mint("lr_a", sa).status_code == 200


def test_corrupt_claim_expiry_does_not_block_forever():
    _agent("lr_a")
    sb = _agent("lr_b")
    with main.get_db() as conn:
        conn.execute(
            "INSERT INTO resource_claims VALUES ('lr_cl1','lr_a',"
            "'repo:o/r/corrupt.py','edit','write','active',?,'never')",
            (time.time() - 100000,))
        conn.commit()
    r = client.post("/claims", json={
        "agent_id": "lr_b", "resource": "repo:o/r/corrupt.py",
        "intent": "edit file", "mode": "write"},
        headers={"X-Agent-Secret": sb})
    assert r.status_code == 201, r.text


def test_corrupt_pop_key_mint_is_409_not_500():
    sa = _agent("lr_a")
    with main.get_db() as conn:
        conn.execute("UPDATE agents SET pop_public_key='!!!notb64'"
                     " WHERE agent_id='lr_a'")
        conn.commit()
    r = _mint("lr_a", sa)
    assert r.status_code == 409, r.text


def test_revoked_agent_cannot_accumulate_contracts_or_scopes():
    _agent("lr_a")
    assert client.post("/agents/lr_a/revoke", headers=ADMIN).status_code == 200
    assert client.post("/contracts", json={
        "agent_id": "lr_a", "intent": "job", "scopes": ["crm:read"]},
        headers=ADMIN).status_code == 409
    assert client.post("/agents/lr_a/scopes", json={"scope": "admin:all"},
                       headers=ADMIN).status_code == 409


# --- probe concurrency / verdict recovery ---------------------------------

def test_done_claim_check_count_recapped_at_probe_time():
    sa = _agent("lr_a")
    cid = _contract()
    with main.get_db() as conn:
        conn.execute("UPDATE task_contracts SET limits=? WHERE contract_id=?",
                     (json.dumps({"verification":
                                  [{"type": "file_exists", "path": "/tmp"}]
                                  * 5000}), cid))
        conn.commit()
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "lr_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 409, r.text


def test_stale_pending_verdicts_reaped_not_bricking():
    sa = _agent("lr_a")
    cid = _contract()
    with main.get_db() as conn:
        for i in range(50):  # interrupted by crashes/restarts long ago
            conn.execute("INSERT INTO verdicts VALUES (?,?, 'lr_a',"
                         "'PENDING','[]',?)",
                         (f"lr_pv{i}", cid, time.time() - 86400))
        conn.commit()
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "lr_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 200 and r.json()["verdict"] == "VERIFIED", r.text


def test_fresh_pending_verdicts_still_cap():
    sa = _agent("lr_a")
    cid = _contract()
    with main.get_db() as conn:
        for i in range(50):
            conn.execute("INSERT INTO verdicts VALUES (?,?, 'lr_a',"
                         "'PENDING','[]',?)",
                         (f"lr_fv{i}", cid, time.time()))
        conn.commit()
    r = client.post(f"/contracts/{cid}/done-claim",
                    params={"agent_id": "lr_a"},
                    headers={"X-Agent-Secret": sa})
    assert r.status_code == 429, r.text


def test_done_claim_concurrency_bounded_with_retryable_429(monkeypatch):
    sa = _agent("lr_a")
    cids = [_contract() for _ in range(8)]

    def slow(chk):
        time.sleep(0.5)
        return {"type": chk["type"], "passed": True, "observed": "ok"}
    monkeypatch.setattr(main, "_run_verification_check", slow)

    def done(cid):
        c = TestClient(main.app, raise_server_exceptions=False)
        return c.post(f"/contracts/{cid}/done-claim",
                      params={"agent_id": "lr_a"},
                      headers={"X-Agent-Secret": sa}).status_code
    with cf.ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(done, cids))
    assert 500 not in codes
    assert 429 in codes and 200 in codes  # bound hit, some verified


def test_conflict_list_capped_with_total():
    sb = _agent("lr_b")
    with main.get_db() as conn:
        for i in range(150):
            conn.execute("INSERT OR IGNORE INTO agents VALUES"
                         " (?,?, 'active',1,'x',NULL)",
                         (f"lrbulk{i}", f"ob{i}"))
            conn.execute("INSERT INTO resource_claims VALUES"
                         " (?,?,?, 'read','read','active',?,?)",
                         (f"lr_bc{i}", f"lrbulk{i}",
                          f"repo:o/r/dir/f{i}.py",
                          time.time(), time.time() + 3600))
        conn.commit()
    r = client.post("/claims", json={
        "agent_id": "lr_b", "resource": "repo:o/r/dir",
        "intent": "edit", "mode": "exclusive"},
        headers={"X-Agent-Secret": sb})
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert len(detail["conflicts"]) == 100
    assert detail["conflicts_total"] == 150
    assert detail["conflicts_truncated"] is True


def test_huge_query_string_rejected_before_auth():
    r = client.get("/claims?resource=" + "x" * 20000, headers=ADMIN)
    assert r.status_code == 414


def test_concurrent_admin_ops_stay_consistent():
    def create(_):
        c = TestClient(main.app, raise_server_exceptions=False)
        return c.post("/agents", json={"agent_id": "lr_a",
                                       "owner_id": "o_lr_a",
                                       "scopes": ["crm:read"]},
                      headers=ADMIN).status_code
    with cf.ThreadPoolExecutor(10) as pool:
        codes = list(pool.map(create, range(10)))
    assert codes.count(201) == 1 and codes.count(409) == 9

    def rotate(_):
        c = TestClient(main.app, raise_server_exceptions=False)
        return c.post("/agents/lr_a/rotate-secret",
                      headers=ADMIN).json()["client_secret"]
    with cf.ThreadPoolExecutor(10) as pool:
        secrets = list(pool.map(rotate, range(10)))
    valid = sum(1 for s in secrets if _mint("lr_a", s).status_code == 200)
    assert valid == 1  # exactly one rotated secret survives


def test_mixed_flood_no_500s():
    agents = []
    for aid in AGENTS:
        agents.append((aid, _agent(aid)))
    codes = []
    lock = threading.Lock()

    def work(n):
        aid, sec = agents[n % len(agents)]
        c = TestClient(main.app, raise_server_exceptions=False)
        for i in range(10):
            kind = (n + i) % 4
            if kind == 0:
                r = c.post("/oauth/token",
                           params={"agent_id": aid,
                                   "requested_scope": "crm:read"},
                           headers={"X-Agent-Secret": sec})
            elif kind == 1:
                r = c.post("/claims", json={
                    "agent_id": aid, "resource": f"repo:o/r/m{n}_{i}.py",
                    "intent": "edit", "mode": "write", "ttl_seconds": 60},
                    headers={"X-Agent-Secret": sec})
            elif kind == 2:
                r = c.post("/oauth/token",
                           params={"agent_id": aid,
                                   "requested_scope": "crm:read"},
                           headers={"X-Agent-Secret": "wrong"})
            else:
                r = c.get("/health")
            with lock:
                codes.append(r.status_code)
    with cf.ThreadPoolExecutor(8) as pool:
        list(pool.map(work, range(8)))
    assert codes and all(code < 500 for code in codes)


# --- restart persistence / CLI recovery -----------------------------------

def _sub_env(db_path):
    return {**os.environ,
            "SCOPR_JWT_SECRET": "super_secret_test_key_999_make_it_long_enough_for_hs256",
            "SCOPR_ADMIN_KEY": "super_secure_admin_key_for_testing_purposes",
            "SCOPR_AUDIT_STDOUT": "false", "SCOPR_DB_PATH": str(db_path),
            "PYTHONPATH": os.path.dirname(os.path.abspath(__file__))}


def test_restart_persistence_claims_contracts_revokes(tmp_path):
    db = tmp_path / "restart.db"
    setup = (
        "import json, scopr.server.main as main\n"
        "from fastapi.testclient import TestClient\n"
        "c=TestClient(main.app, raise_server_exceptions=False)\n"
        "A={'X-Admin-Key': main.ADMIN_KEY}\n"
        "a=c.post('/agents',json={'agent_id':'s_a','owner_id':'o1',"
        "'scopes':['crm:read']},headers=A).json()\n"
        "b=c.post('/agents',json={'agent_id':'s_b','owner_id':'o2',"
        "'scopes':['crm:read']},headers=A).json()\n"
        "c.post('/claims',json={'agent_id':'s_a','resource':'repo:o/r/f.py',"
        "'intent':'edit','mode':'write'},"
        "headers={'X-Agent-Secret':a['client_secret']})\n"
        "ct=c.post('/contracts',json={'agent_id':'s_a','intent':'job',"
        "'scopes':['crm:read'],'limits':{'verification':"
        "[{'type':'file_exists','path':'/tmp'}]},'max_actions':5,"
        "'ttl_seconds':3600},headers=A).json()\n"
        "tok=c.post('/oauth/token',params={'agent_id':'s_a',"
        "'requested_scope':'crm:read','contract_id':ct['contract_id']},"
        "headers={'X-Agent-Secret':a['client_secret']}).json()['access_token']\n"
        "c.post('/oauth/verify',headers={'Authorization':f'Bearer {tok}'})\n"
        "c.post('/agents/s_b/revoke',headers=A)\n"
        "print(json.dumps({'sa':a['client_secret'],'sb':b['client_secret'],"
        "'cid':ct['contract_id'],'tok':tok}))\n")
    r = subprocess.run([sys.executable, "-c", setup], env=_sub_env(db),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    state = json.loads(r.stdout.strip().splitlines()[-1])

    check = (
        "import json, scopr.server.main as main\n"
        "from fastapi.testclient import TestClient\n"
        "c=TestClient(main.app, raise_server_exceptions=False)\n"
        "A={'X-Admin-Key': main.ADMIN_KEY}\n"
        f"st={state!r}\n"
        "out={}\n"
        "out['claim_listed']=len(c.get('/claims',"
        "params={'resource':'repo:o/r/f.py'},headers=A)"
        ".json()['active_claims'])\n"
        "out['revoked_mint']=c.post('/oauth/token',"
        "params={'agent_id':'s_b','requested_scope':'crm:read'},"
        "headers={'X-Agent-Secret':st['sb']}).status_code\n"
        "out['old_token']=c.post('/oauth/verify',"
        "headers={'Authorization':'Bearer '+st['tok']}).status_code\n"
        "con=c.get('/contracts/'+st['cid'],headers=A).json()\n"
        "out['actions_used']=con['actions_used']\n"
        "print(json.dumps(out))\n")
    r = subprocess.run([sys.executable, "-c", check], env=_sub_env(db),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {"claim_listed": 1, "revoked_mint": 403,
                   "old_token": 200, "actions_used": 2}


def test_cli_corrupt_db_clean_refusal_no_traceback(tmp_path):
    db = tmp_path / "corrupt.db"
    db.write_bytes(b"not a database" * 100)
    r = subprocess.run(
        [sys.executable, "-m", "scopr.cli", "serve", "--port", "18099",
         "--db", str(db)],
        env=_sub_env(db), capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert "refusing to start" in r.stderr
    assert "Traceback" not in r.stderr


# --- SDK retry/timeout misuse ----------------------------------------------

@pytest.mark.parametrize("bad", [None, 0, -1, "5", float("inf"),
                                 float("nan"), True, (1, 0), (1,)])
def test_sdk_timeout_misuse_rejected_at_construction(bad):
    with pytest.raises(ValueError):
        ScoprClient(base_url="http://127.0.0.1:8000", timeout=bad)


def test_sdk_timeout_tuple_accepted_and_pop_key_validated():
    ScoprClient(base_url="http://127.0.0.1:8000", timeout=(2, 5))
    with pytest.raises(ValueError):
        ScoprClient(base_url="http://127.0.0.1:8000", pop_private_key="!!!")
    priv, _pub = generate_pop_keypair()
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="x",
                      pop_private_key=priv)
    with pytest.raises(PermissionError):
        sdk.verify_token("not-a-jwt")


class _Resp:
    def __init__(self, code, body, headers=None):
        self.status_code = code
        self._body = body
        self.text = json.dumps(body)
        self.headers = headers or {}

    def json(self):
        return self._body


def test_sdk_claims_release_failure_does_not_mask_body_error():
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="x")

    def fake_post(url, **kw):
        if url.endswith("/claims"):
            return _Resp(201, {"claim_id": "c1"})
        return _Resp(500, {"detail": "boom"})
    sdk.session.post = fake_post
    with pytest.raises(ValueError, match="original"):
        with sdk.claims("a", "repo:o/r/f", "edit"):
            raise ValueError("original work error")
    # Clean body + failed release still surfaces.
    with pytest.raises(RuntimeError, match="release failed"):
        with sdk.claims("a", "repo:o/r/f", "edit"):
            pass


def test_sdk_done_claim_retries_429_bounded():
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="x")
    calls = []

    def fake_post(url, **kw):
        calls.append(url)
        if len(calls) < 3:
            return _Resp(429, {"detail": "busy"},
                         headers={"Retry-After": "0"})
        return _Resp(200, {"verdict": "VERIFIED"})
    sdk.session.post = fake_post
    assert sdk.claim_done("a", "cid")["verdict"] == "VERIFIED"
    assert len(calls) == 3


def test_sdk_expired_cached_token_reminted_before_action():
    import datetime
    import jwt as pyjwt
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="x")
    expired = pyjwt.encode(
        {"sub": "a", "scope": "s", "jti": "1",
         "exp": datetime.datetime.now(datetime.timezone.utc)
         - datetime.timedelta(hours=1)}, "k" * 32, algorithm="HS256")
    sdk._cached_tokens[("a", "s", None)] = expired
    posts = []

    def fake_post(url, **kw):
        posts.append(url)
        if "/oauth/token" in url:
            return _Resp(200, {"access_token": "fresh"})
        assert kw["headers"]["Authorization"] == "Bearer fresh"
        return _Resp(200, {"ok": True})
    sdk.session.post = fake_post
    assert sdk.execute_action("a", "s", "/resource/github/commit") == {"ok": True}
    # Mint first: the action was never POSTed with the dead token.
    assert posts[0].endswith("/oauth/token") and len(posts) == 2


def test_sdk_protect_reuses_cached_token():
    sdk = ScoprClient(base_url="http://127.0.0.1:8000", agent_secret="x")
    mints = []
    sdk.get_token = lambda *a, **k: mints.append(1) or "tok"
    # Seed a fresh cache entry so protect must not mint at all.
    import datetime
    import jwt as pyjwt
    fresh = pyjwt.encode(
        {"sub": "a", "scope": "s", "jti": "1",
         "exp": datetime.datetime.now(datetime.timezone.utc)
         + datetime.timedelta(minutes=10)}, "k" * 32, algorithm="HS256")
    sdk._cached_tokens[("a", "s", None)] = fresh
    sdk.verify_token = lambda tok: {"agent_id": "a", "granted_scope": "s"}

    @sdk.protect(agent_id="a", scope="s")
    def tool():
        return "ran"
    assert tool() == "ran" and tool() == "ran"
    assert mints == []


# --- MCP guard integration --------------------------------------------------

def test_mcp_guard_async_handler_and_validation():
    class FakeClient:
        def get_token(self, agent_id, scope):
            return "tok"

        def verify_token(self, token):
            return {"agent_id": "a", "granted_scope": "s"}
    guard = McpGuard(FakeClient(), "a", {"tool": "s"})

    async def handler(x: int) -> int:
        return x + 1
    wrapped = guard.wrap("tool", handler)
    assert inspect.iscoroutinefunction(wrapped)
    assert asyncio.run(wrapped(1)) == 2
    with pytest.raises(ValueError):
        McpGuard(FakeClient(), "a", {"tool": "  "})
    with pytest.raises(ValueError):
        McpGuard(FakeClient(), "", {"tool": "s"})
