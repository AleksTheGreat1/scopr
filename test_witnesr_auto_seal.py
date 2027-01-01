# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Scopr -> Witnesr auto-sealing: verdicts/receipts/conflict stops
seal themselves when configured; off by default; sealing failure
queues durably and never breaks the verdict path; no double-seal."""
import os
import sqlite3
import sys
import uuid

os.environ.setdefault("SCOPR_JWT_SECRET",
                      "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY",
                      "super_secure_admin_key_for_testing_purposes")

import pytest
from fastapi.testclient import TestClient

import scopr.server.main as main
from scopr.server.witnesr_seal import SealConfigError, WitnesrSealer

# Real Witnesr: installed package, else the sibling clone in this
# workspace. Scopr-only CI skips the real-ledger tests; the fake-
# ledger unit tests still cover queue/idempotency/failure isolation.
try:
    import witnesr  # noqa: F401
except ImportError:
    _sibling = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "..", "witnesr")
    if os.path.isdir(os.path.join(_sibling, "witnesr")):
        sys.path.insert(0, os.path.abspath(_sibling))
    try:
        import witnesr  # noqa: F401
    except ImportError:
        witnesr = None

client = TestClient(main.app)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
HMAC_KEY = "witnesr-auto-seal-test-hmac-key-0123456789"


class FakeLedger:
    """Minimal Witnesr stand-in with idempotency semantics."""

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
        if idempotency_key:
            self.by_idem[idempotency_key] = entry
        return entry

    def close(self):
        pass


def _sealer(tmp_path, ledger=None, **kwargs):
    ledger = ledger or FakeLedger()
    sealer = WitnesrSealer(
        str(tmp_path / "witnesr.db"),
        queue_db_path=str(tmp_path / "scopr.db"),
        hmac_key=HMAC_KEY,
        ledger_factory=lambda db, private_key=None, hmac_key=None: ledger,
        **kwargs)
    return sealer, ledger


# --- configuration -----------------------------------------------------

def test_off_by_default(tmp_path):
    assert WitnesrSealer.from_env(str(tmp_path / "q.db"), environ={}) is None
    # A key alone does not enable sealing.
    assert WitnesrSealer.from_env(
        str(tmp_path / "q.db"),
        environ={"SCOPR_WITNESR_PRIVATE_KEY": "x"}) is None


def test_configured_but_broken_fails_closed(tmp_path):
    q = str(tmp_path / "q.db")
    with pytest.raises(SealConfigError):  # DB set, no key
        WitnesrSealer.from_env(q, environ={"SCOPR_WITNESR_DB": "w.db"})
    with pytest.raises(SealConfigError):  # both keys
        WitnesrSealer.from_env(q, environ={
            "SCOPR_WITNESR_DB": "w.db",
            "SCOPR_WITNESR_PRIVATE_KEY": "x", "SCOPR_WITNESR_KEY": HMAC_KEY})
    with pytest.raises(SealConfigError):  # short HMAC key
        WitnesrSealer.from_env(q, environ={
            "SCOPR_WITNESR_DB": "w.db", "SCOPR_WITNESR_KEY": "short"})
    with pytest.raises(SealConfigError):  # HMAC key shared with server
        WitnesrSealer.from_env(q, environ={
            "SCOPR_WITNESR_DB": "w.db", "SCOPR_WITNESR_KEY": HMAC_KEY},
            forbidden_hmac_keys=(HMAC_KEY,))
    def _missing(db, private_key=None, hmac_key=None):
        raise SealConfigError("witnesr package is not installed")
    with pytest.raises(SealConfigError):  # package missing
        WitnesrSealer.from_env(q, environ={
            "SCOPR_WITNESR_DB": "w.db", "SCOPR_WITNESR_KEY": HMAC_KEY},
            ledger_factory=_missing)


# --- queue / idempotency / failure isolation ----------------------------

def test_seal_and_idempotent_reseal(tmp_path):
    sealer, ledger = _sealer(tmp_path)
    first = sealer.seal("verdict", {"verdict": "VERIFIED"},
                        contract_id="c1", idempotency_key="scopr:verdict:v1")
    again = sealer.seal("verdict", {"verdict": "VERIFIED"},
                        contract_id="c1", idempotency_key="scopr:verdict:v1")
    assert first["status"] == again["status"] == "sealed"
    assert first["seq"] == again["seq"] == 1
    assert len(ledger.entries) == 1  # no double-seal on retry
    assert sealer.status()["sealed"] == 1


def test_failure_queues_then_flush_recovers(tmp_path):
    sealer, ledger = _sealer(tmp_path)
    ledger.fail_with = sqlite3.OperationalError("database is locked")
    result = sealer.seal("verdict", {"verdict": "FALSE"},
                         contract_id="c1", idempotency_key="k1")
    assert result["status"] == "pending"  # never raises, honest status
    assert sealer.status()["pending"] == 1
    assert sealer.health_status() == "pending"
    ledger.fail_with = None
    # Backoff has not elapsed; operator flush forces due rows only,
    # so rewind next_attempt_at the way time passing would.
    conn = sqlite3.connect(sealer.queue_db_path)
    conn.execute("UPDATE witnesr_seal_queue SET next_attempt_at = 0")
    conn.commit(); conn.close()
    flushed = sealer.flush_pending()
    assert flushed == {"attempted": 1, "sealed": 1, "still_pending": 0}
    assert len(ledger.entries) == 1
    assert sealer.status()["status"] == "ok"


def test_max_attempts_marks_failed_then_admin_flush_recovers(tmp_path):
    sealer, ledger = _sealer(tmp_path, max_attempts=2)
    ledger.fail_with = sqlite3.OperationalError("disk full")
    assert sealer.seal("verdict", {}, idempotency_key="k1")["status"] \
        == "pending"
    # Re-sealing inside the backoff window must not burn attempts;
    # rewind next_attempt_at the way time passing would.
    assert sealer.seal("verdict", {}, idempotency_key="k1")["status"] \
        == "pending"
    conn = sqlite3.connect(sealer.queue_db_path)
    conn.execute("UPDATE witnesr_seal_queue SET next_attempt_at = 0")
    conn.commit(); conn.close()
    assert sealer.seal("verdict", {}, idempotency_key="k1")["status"] \
        == "failed"
    assert sealer.status()["failed"] == 1
    ledger.fail_with = None
    flushed = sealer.flush_pending(include_failed=True)
    assert flushed["sealed"] == 1
    assert sealer.status()["status"] == "ok"


def test_oversize_and_rejected_payloads_seal_by_reference(tmp_path):
    sealer, ledger = _sealer(tmp_path)
    big = {"blob": "x" * (70 * 1024)}
    result = sealer.seal("receipt", big, contract_id="c1",
                         idempotency_key="big1")
    assert result["status"] == "sealed" and result["by_reference"]
    assert ledger.entries[0]["payload"]["sealed_by_reference"] is True
    assert ledger.entries[0]["payload"]["payload_bytes"] > 64 * 1024

    class RejectingLedger(FakeLedger):
        def append(self, kind, payload, contract_id=None, ts=None,
                   idempotency_key=None):
            if not payload.get("sealed_by_reference"):
                raise ValueError("payload string contains control chars")
            return super().append(kind, payload, contract_id, ts,
                                  idempotency_key)
    sealer2, ledger2 = _sealer(tmp_path / "b", ledger=RejectingLedger())
    result = sealer2.seal("verdict", {"observed": "bad\x00text"},
                          idempotency_key="rej1")
    assert result["status"] == "sealed" and result["by_reference"]
    assert ledger2.entries[0]["payload"]["reason"] == "payload_rejected"


def test_pending_cap_attempts_direct_without_growing_queue(tmp_path):
    sealer, ledger = _sealer(tmp_path, max_pending=1)
    ledger.fail_with = sqlite3.OperationalError("locked")
    assert sealer.seal("verdict", {}, idempotency_key="k1")["status"] \
        == "pending"
    # Queue full + ledger down: reported failed, queue does not grow.
    assert sealer.seal("verdict", {}, idempotency_key="k2")["status"] \
        == "failed"
    assert sealer.status()["pending"] == 1
    ledger.fail_with = None
    # Queue still full of k1, but a healthy ledger seals directly.
    assert sealer.seal("verdict", {}, idempotency_key="k3")["status"] \
        == "sealed"


# --- API level ------------------------------------------------------------

def _provision(agent_id, owner_id):
    response = client.post("/agents", json={
        "agent_id": agent_id, "owner_id": owner_id,
        "scopes": ["files:write"]}, headers=ADMIN)
    assert response.status_code == 201, response.text
    return response.json()["client_secret"]


@pytest.fixture()
def real_sealer(tmp_path, monkeypatch):
    if witnesr is None:
        pytest.skip("witnesr package not available")
    private_key, public_key = witnesr.generate_keypair()
    sealer = WitnesrSealer(
        str(tmp_path / "witnesr.db"), queue_db_path=main.DB_FILE,
        private_key=private_key)
    monkeypatch.setattr(main, "WITNESR_SEALER", sealer)
    yield sealer, public_key
    sealer.stop()


def test_api_auto_seals_verdict_receipt_and_conflict(tmp_path, real_sealer):
    sealer, public_key = real_sealer
    suffix = uuid.uuid4().hex[:8]
    agent_a, agent_b = f"seal_a_{suffix}", f"seal_b_{suffix}"
    secret_a = _provision(agent_a, f"owner_a_{suffix}")
    secret_b = _provision(agent_b, f"owner_b_{suffix}")
    resource = f"repo:acme/app/src/seal_{suffix}.py"
    granted = client.post("/claims", json={
        "agent_id": agent_a, "resource": resource,
        "intent": "fix the parser", "mode": "write"},
        headers={"X-Agent-Secret": secret_a})
    assert granted.status_code == 201, granted.text

    conflict = client.post("/claims", json={
        "agent_id": agent_b, "resource": resource,
        "intent": "rewrite the parser", "mode": "write"},
        headers={"X-Agent-Secret": secret_b})
    assert conflict.status_code == 409
    detail = conflict.json()["detail"]
    assert detail["verdict"] == "stop_and_ask"
    assert detail["witnesr_seal"]["status"] == "sealed"

    target = tmp_path / "out.txt"
    target.write_text("done")
    contract = client.post("/contracts", json={
        "agent_id": agent_a, "intent": "write out.txt",
        "scopes": ["files:write"],
        "limits": {"verification": [
            {"type": "file_exists", "path": str(target)}]}},
        headers=ADMIN).json()
    contract_id = contract["contract_id"]

    verdict = client.post(
        f"/contracts/{contract_id}/done-claim",
        params={"agent_id": agent_a},
        headers={"X-Agent-Secret": secret_a})
    assert verdict.status_code == 200, verdict.text
    body = verdict.json()
    assert body["verdict"] == "VERIFIED"
    assert body["witnesr_seal"]["status"] == "sealed"
    assert isinstance(body["witnesr_seal"]["seq"], int)

    receipt = client.get(f"/contracts/{contract_id}/receipt", headers=ADMIN)
    assert receipt.status_code == 200
    assert receipt.headers["X-Witnesr-Seal"] == "sealed"
    # Re-issuing an unchanged receipt does not double-seal.
    sealed_before = sealer.status()["sealed"]
    receipt2 = client.get(f"/contracts/{contract_id}/receipt",
                          headers=ADMIN)
    assert receipt2.headers["X-Witnesr-Seal"] == "sealed"
    assert sealer.status()["sealed"] == sealed_before

    # The pack verifies offline with the public key only, and holds
    # exactly the conflict stop, verdict, and receipt.
    pack = sealer._get_ledger().export_pack()
    assert [e["kind"] for e in pack["entries"]] == [
        "claim_conflict", "verdict", "receipt"]
    ok, problems = witnesr.verify_pack(pack, public_key=public_key)
    assert ok, problems
    verdict_entry = pack["entries"][1]
    assert verdict_entry["contract_id"] == contract_id
    assert verdict_entry["payload"]["verdict"] == "VERIFIED"

    status = client.get("/admin/witnesr-seal/status", headers=ADMIN)
    assert status.status_code == 200
    assert status.json()["configured"] is True
    assert status.json()["public_key"] == public_key
    assert client.get("/admin/witnesr-seal/status").status_code in (401, 403)
    flushed = client.post("/admin/witnesr-seal/flush", headers=ADMIN)
    assert flushed.status_code == 200
    assert flushed.json()["still_pending"] == 0
    assert client.get("/health").json()["witnesr_seal"] == "ok"


def test_api_sealing_failure_never_breaks_verdict(tmp_path, monkeypatch):
    ledger = FakeLedger()
    ledger.fail_with = sqlite3.OperationalError("database is locked")
    sealer = WitnesrSealer(
        str(tmp_path / "witnesr.db"), queue_db_path=main.DB_FILE,
        hmac_key=HMAC_KEY,
        ledger_factory=lambda db, private_key=None, hmac_key=None: ledger)
    monkeypatch.setattr(main, "WITNESR_SEALER", sealer)
    suffix = uuid.uuid4().hex[:8]
    agent = f"seal_fail_{suffix}"
    secret = _provision(agent, f"owner_{suffix}")
    target = tmp_path / "out.txt"
    target.write_text("done")
    contract = client.post("/contracts", json={
        "agent_id": agent, "intent": "write out.txt",
        "scopes": ["files:write"],
        "limits": {"verification": [
            {"type": "file_exists", "path": str(target)}]}},
        headers=ADMIN).json()
    verdict = client.post(
        f"/contracts/{contract['contract_id']}/done-claim",
        params={"agent_id": agent}, headers={"X-Agent-Secret": secret})
    assert verdict.status_code == 200, verdict.text
    assert verdict.json()["verdict"] == "VERIFIED"  # verdict stands
    assert verdict.json()["witnesr_seal"]["status"] == "pending"
    assert client.get("/health").json()["witnesr_seal"] == "pending"
    # Ledger recovers: queued seal lands, exactly once.
    ledger.fail_with = None
    conn = sqlite3.connect(main.DB_FILE)
    conn.execute("UPDATE witnesr_seal_queue SET next_attempt_at = 0"
                 " WHERE idem_key LIKE ?", (f"%{contract['contract_id']}%",))
    conn.commit(); conn.close()
    # Verdict idem key carries verdict_id, not contract_id; flush all due.
    conn = sqlite3.connect(main.DB_FILE)
    conn.execute("UPDATE witnesr_seal_queue SET next_attempt_at = 0"
                 " WHERE status = 'pending'")
    conn.commit(); conn.close()
    assert sealer.flush_pending()["sealed"] >= 1
    assert len([e for e in ledger.entries if e["kind"] == "verdict"]) == 1


def test_api_off_by_default(monkeypatch):
    monkeypatch.setattr(main, "WITNESR_SEALER", None)
    assert client.get("/health").json()["witnesr_seal"] == "off"
    status = client.get("/admin/witnesr-seal/status", headers=ADMIN)
    assert status.json()["configured"] is False
    assert status.json()["status"] == "off"
    flush = client.post("/admin/witnesr-seal/flush", headers=ADMIN)
    assert flush.status_code == 409
