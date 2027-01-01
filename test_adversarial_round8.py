# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 8 regression tests (local, unpublished).

Headlines: small-order PoP keys were forgeable without a private key;
the auto-seal queue reported a different payload sealed under a
reused/truncated idempotency key, burned retry attempts inside the
backoff window, altered/crashed on non-JSON-exact payloads, and
silently recreated a deleted Witnesr ledger as a fresh chain.
"""
import asyncio
import base64
import inspect
import os
import sqlite3

os.environ.setdefault("SCOPR_JWT_SECRET",
                      "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY",
                      "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import pytest
from fastapi.testclient import TestClient

import scopr.server.main as main
from scopr.integrations.mcp_guard import McpGuard
from scopr.sdk.scopr_sdk import ScoprClient
from scopr.server.witnesr_seal import WitnesrSealer

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
HMAC_KEY = "witnesr-auto-seal-test-hmac-key-0123456789"


class FakeLedger:
    def __init__(self):
        self.entries = []
        self.by_idem = {}
        self.fail_with = None
        self.public_key = None

    def append(self, kind, payload, contract_id=None, ts=None,
               idempotency_key=None):
        if self.fail_with is not None:
            raise self.fail_with
        if idempotency_key in self.by_idem:
            existing = self.by_idem[idempotency_key]
            if (existing["kind"] != kind
                    or existing["payload"] != payload
                    or existing["contract_id"] != contract_id):
                raise ValueError(
                    "idempotency_key already used for a different entry")
            return existing
        entry = {"seq": len(self.entries) + 1, "kind": kind,
                 "payload": payload, "contract_id": contract_id}
        self.entries.append(entry)
        self.by_idem[idempotency_key] = entry
        return entry

    def close(self):
        pass


def _sealer(tmp_path, ledger=None, **kwargs):
    ledger = ledger or FakeLedger()
    return WitnesrSealer(
        str(tmp_path / "witnesr.db"),
        queue_db_path=str(tmp_path / "scopr.db"),
        hmac_key=HMAC_KEY,
        ledger_factory=lambda db, private_key=None, hmac_key=None: ledger,
        **kwargs), ledger


# --- PoP small-order forgery -------------------------------------------

def test_small_order_pop_key_rejected_at_provisioning():
    identity = base64.b64encode(b"\x01" + b"\x00" * 31).decode()
    zero = base64.b64encode(b"\x00" * 32).decode()
    for key in (identity, zero):
        with pytest.raises(ValueError):
            main.pop_thumbprint(key)
        r = client.post("/agents", headers=ADMIN, json={
            "agent_id": "r8_pop", "owner_id": "o1",
            "scopes": ["crm:read"], "pop_public_key": key})
        assert r.status_code == 400, r.text
    # Non-canonical base64 (pad-bit variant) is a second spelling.
    from scopr.sdk.scopr_sdk import generate_pop_keypair
    _, pub = generate_pop_keypair()
    assert main.pop_thumbprint(pub)


# --- auto-seal idempotency / backoff / payload exactness ----------------

def test_seal_idem_reuse_for_different_payload_not_reported_sealed(tmp_path):
    sealer, ledger = _sealer(tmp_path)
    assert sealer.seal("verdict", {"v": "VERIFIED"}, contract_id="c1",
                       idempotency_key="k1")["status"] == "sealed"
    again = sealer.seal("verdict", {"v": "FALSE"}, contract_id="c2",
                        idempotency_key="k1")
    assert again["status"] == "failed" and again["seq"] is None
    assert len(ledger.entries) == 1
    # Identical re-seal still returns the original seal.
    same = sealer.seal("verdict", {"v": "VERIFIED"}, contract_id="c1",
                       idempotency_key="k1")
    assert same["status"] == "sealed" and same["seq"] == 1


def test_seal_idem_key_never_truncated_into_collision(tmp_path):
    sealer, ledger = _sealer(tmp_path)
    long_key = "x" * 128
    assert sealer.seal("verdict", {"v": 1},
                       idempotency_key=long_key + "AAAA")["status"] == "failed"
    assert sealer.seal("verdict", {"v": 2},
                       idempotency_key=long_key + "BBBB")["status"] == "failed"
    assert ledger.entries == []


def test_seal_respects_backoff_no_attempt_burning(tmp_path):
    sealer, ledger = _sealer(tmp_path, max_attempts=3)
    ledger.fail_with = RuntimeError("ledger down")
    for _ in range(10):
        assert sealer.seal("receipt", {"x": 1},
                           idempotency_key="r1")["status"] == "pending"
    conn = sqlite3.connect(sealer.queue_db_path)
    attempts = conn.execute(
        "SELECT attempts FROM witnesr_seal_queue WHERE idem_key='r1'"
    ).fetchone()[0]
    conn.close()
    assert attempts == 1  # one real attempt; the rest were backoff hits
    ledger.fail_with = None
    conn = sqlite3.connect(sealer.queue_db_path)
    conn.execute("UPDATE witnesr_seal_queue SET next_attempt_at = 0")
    conn.commit(); conn.close()
    assert sealer.flush_pending()["sealed"] == 1


def test_seal_non_json_exact_payloads_seal_by_reference(tmp_path):
    sealer, ledger = _sealer(tmp_path)
    for i, payload in enumerate([
            {"x": "\ud800"},                 # lone surrogate
            {1: "a", True: "b"},             # key collapse
            {"t": (1, 2)},                   # tuple -> list alteration
    ]):
        result = sealer.seal("verdict", payload,
                             idempotency_key=f"bad{i}")
        assert result["status"] == "sealed" and result["by_reference"], payload
    deep = {}
    cur = deep
    for _ in range(5000):
        cur["a"] = {}
        cur = cur["a"]
    result = sealer.seal("verdict", deep, idempotency_key="deep")
    assert result["status"] == "sealed" and result["by_reference"]


def test_seal_deleted_ledger_not_silently_recreated(tmp_path):
    # Real Witnesr if available (sibling clone in this workspace).
    import sys
    sibling = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "witnesr")
    if os.path.isdir(os.path.join(sibling, "witnesr")):
        sys.path.insert(0, os.path.abspath(sibling))
    pytest.importorskip("witnesr")
    sealer = WitnesrSealer(str(tmp_path / "w.db"),
                           queue_db_path=str(tmp_path / "q.db"),
                           hmac_key=HMAC_KEY)
    assert sealer.seal("verdict", {"v": 1},
                       idempotency_key="a")["status"] == "sealed"
    sealer._drop_ledger()
    os.unlink(tmp_path / "w.db")
    for suffix in ("-wal", "-shm"):
        try:
            os.unlink(str(tmp_path / "w.db") + suffix)
        except OSError:
            pass
    assert sealer.status()["status"] == "failed"
    assert sealer.seal("verdict", {"v": 2},
                       idempotency_key="b")["status"] == "pending"
    assert not os.path.exists(tmp_path / "w.db")  # no fresh chain


# --- SDK / MCP misuse ----------------------------------------------------

def test_sdk_protect_async_authorizes_on_await_not_call():
    sdk = ScoprClient(agent_secret="x")
    calls = []
    sdk.get_token_cached = lambda *a, **k: calls.append("mint") or "tok"
    sdk.verify_token = lambda t: calls.append("verify") or {
        "agent_id": "a", "granted_scope": "s"}

    @sdk.protect("a", "s")
    async def tool():
        calls.append("ran")
        return 42

    assert inspect.iscoroutinefunction(tool)
    coro = tool()
    assert calls == []  # no budget spent before await
    assert asyncio.run(coro) == 42
    assert calls == ["mint", "verify", "ran"]


def test_sdk_cached_token_lifetime_not_silently_extended():
    import datetime

    import jwt as pyjwt
    sdk = ScoprClient(agent_secret="x")
    tok60 = pyjwt.encode(
        {"exp": datetime.datetime.now(datetime.timezone.utc)
         + datetime.timedelta(minutes=60)}, "k" * 32, algorithm="HS256")
    sdk._cached_tokens[("a", "s", None)] = tok60
    sdk._cached_token_lifetimes[("a", "s", None)] = 60
    minted = []
    sdk.get_token = lambda *a, **k: minted.append(k) or "fresh-1min"
    assert sdk.get_token_cached("a", "s", expires_in_minutes=1) == "fresh-1min"
    assert minted and minted[0]["expires_in_minutes"] == 1


def test_mcp_guard_async_callable_and_wiring_validation():
    class FakeClient:
        def get_token(self, agent_id, scope):
            return "tok"

        def verify_token(self, token):
            return {"agent_id": "a", "granted_scope": "s"}

    class AsyncTool:
        async def __call__(self):
            return 7

    guard = McpGuard(FakeClient(), "a", {"t": "s"})
    wrapped = guard.wrap("t", AsyncTool())
    assert inspect.iscoroutinefunction(wrapped)
    assert asyncio.run(wrapped()) == 7
    with pytest.raises(PermissionError):
        McpGuard(FakeClient(), "a", {}).wrap_tools({"nope": lambda: 1})


# --- claim intent / namespace / receipt window ---------------------------

def test_write_intent_synonyms_and_foreign_verbs_not_read():
    for intent in ("review hotfix", "review and mutate records",
                   "inspect teardown plan", "review borrar todo",
                   "audit provision users", "review backfill"):
        assert main._has_write_intent(intent), intent
        assert main._infer_mode(intent) == "write", intent


def test_namespace_synonyms_conflict():
    assert main._normalize_resource("github:o/r/f.py") == \
        main._normalize_resource("repo:o/r/f.py")
    assert main._normalize_resource("gitlab:o/r/f.py") == "repo:o/r/f.py"
    assert main._normalize_resource("database:users") == \
        main._normalize_resource("db:users")
    assert main._normalize_resource("filesystem:/etc/passwd") == \
        main._normalize_resource("file:/etc/passwd")


def test_receipt_window_ends_at_contract_expiry():
    r = client.post("/agents", headers=ADMIN, json={
        "agent_id": "r8_receipt", "owner_id": "o1", "scopes": ["crm:read"]})
    if r.status_code == 409:  # rerun against a shared test DB
        pass
    else:
        assert r.status_code == 201, r.text
    r = client.post("/contracts", headers=ADMIN, json={
        "agent_id": "r8_receipt", "intent": "job", "scopes": ["crm:read"],
        "ttl_seconds": 60})
    assert r.status_code == 201, r.text
    contract = r.json()
    with main.get_db() as conn:
        conn.execute(
            "INSERT INTO resource_claims (claim_id, agent_id, resource,"
            " intent, mode, status, created_at, expires_at)"
            " VALUES ('r8-next-job', 'r8_receipt', 'repo:o/r/next.py',"
            " 'next job', 'write', 'active', ?, ?)",
            (contract["expires_at"] + 3600, contract["expires_at"] + 7200))
        conn.commit()
    receipt = client.get(f"/contracts/{contract['contract_id']}/receipt",
                         headers=ADMIN).json()
    assert all(c["claim_id"] != "r8-next-job"
               for c in receipt["resource_claims"])


def test_claim_expiry_sweep_uses_index_ranges():
    # Gaps test 2027-01-02: OR/typeof sweep scanned all active claims
    # per claim (p99 seconds at concurrency 25+). Split ranges must
    # use idx_claims_status_expiry and still expire corrupt TEXT expiry.
    import time as _time
    now = _time.time()
    with main.get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO resource_claims (claim_id, agent_id,"
            " resource, intent, mode, status, created_at, expires_at)"
            " VALUES ('r8-corrupt-expiry', 'r8_receipt', 'repo:o/r/x.py',"
            " 'job', 'write', 'active', ?, 'never')", (now,))
        conn.commit()
        for sql in (
            "UPDATE resource_claims SET status='expired'"
            " WHERE status='active' AND expires_at <= ?",
            "UPDATE resource_claims SET status='expired'"
            " WHERE status='active' AND expires_at > ? + 8 * 86400",
        ):
            plan = " ".join(
                str(r[3]) for r in conn.execute(
                    "EXPLAIN QUERY PLAN " + sql, (now,)))
            assert "idx_claims_status_expiry" in plan, plan
            assert "expires_at>" in plan or "expires_at<" in plan, plan
        main._expire_stale_claims(conn.cursor(), now)
        conn.commit()
        row = conn.execute(
            "SELECT status FROM resource_claims"
            " WHERE claim_id='r8-corrupt-expiry'").fetchone()
        assert row[0] == "expired"
