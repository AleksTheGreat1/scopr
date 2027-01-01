# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Suite v4 stage 2: rate limiting, SQLite PoP nonces, pinned probes,
signed audit stream."""
import base64
import hashlib
import hmac
import json
import os
import socket
import time
from unittest.mock import patch

os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import pytest
import scopr.server.main as main
from fastapi.testclient import TestClient
from scopr.sdk.scopr_sdk import generate_pop_keypair

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}
AGENTS = ("rl_agent", "rl_agent2", "pop_db_agent")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    main.init_db()
    with main.get_db() as conn:
        conn.execute("DELETE FROM agent_scopes WHERE agent_id IN (?,?,?)", AGENTS)
        conn.execute("DELETE FROM agents WHERE agent_id IN (?,?,?)", AGENTS)
        conn.execute("DELETE FROM pop_nonces")
        conn.execute("DELETE FROM audit_logs WHERE event_type='rate_limited'")
        conn.commit()
    main._RATE_COUNTERS.clear()
    yield
    main._RATE_COUNTERS.clear()


def _provision(agent_id):
    r = client.post("/agents", json={"agent_id": agent_id, "owner_id": "o1",
                                     "scopes": ["crm:read"]}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["client_secret"]


def _mint(agent_id, secret):
    return client.post("/oauth/token",
                       params={"agent_id": agent_id,
                               "requested_scope": "crm:read"},
                       headers={"X-Agent-Secret": secret})


def test_mint_rate_limit_429_one_audit_event(monkeypatch):
    monkeypatch.setenv("SCOPR_RATE_LIMIT_MINT_PER_AGENT_PER_MINUTE", "3")
    secret = _provision("rl_agent")
    for _ in range(3):
        assert _mint("rl_agent", secret).status_code == 200
    for _ in range(3):  # repeated blocks must not flood the audit log
        r = _mint("rl_agent", secret)
        assert r.status_code == 429
        assert r.headers.get("retry-after")
    with main.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM audit_logs"
                         " WHERE event_type='rate_limited'").fetchone()[0]
    assert n == 1


def test_legit_other_agent_unaffected(monkeypatch):
    monkeypatch.setenv("SCOPR_RATE_LIMIT_MINT_PER_AGENT_PER_MINUTE", "2")
    s1, s2 = _provision("rl_agent"), _provision("rl_agent2")
    assert _mint("rl_agent", s1).status_code == 200
    assert _mint("rl_agent", s1).status_code == 200
    assert _mint("rl_agent", s1).status_code == 429
    assert _mint("rl_agent2", s2).status_code == 200


def test_auth_failure_flood_blocked(monkeypatch):
    # Round 7: blocking is per-IP. A per-agent block keyed on the
    # claimed (unauthenticated) agent_id let anyone lock a victim out.
    monkeypatch.setenv("SCOPR_RATE_LIMIT_AUTH_FAILURE_PER_AGENT_PER_MINUTE", "1000")
    monkeypatch.setenv("SCOPR_RATE_LIMIT_AUTH_FAILURE_PER_IP_PER_MINUTE", "2")
    _provision("rl_agent")
    codes = [_mint("rl_agent", "wrong").status_code for _ in range(4)]
    assert codes[:3] == [403, 403, 403]
    assert codes[3] == 429


def test_claims_default_limit_allows_burst():
    secret = _provision("rl_agent")
    for i in range(20):
        r = client.post("/claims",
                        json={"agent_id": "rl_agent",
                              "resource": f"repo:o/r/f{i}.py",
                              "intent": "edit file", "mode": "write"},
                        headers={"X-Agent-Secret": secret})
        assert r.status_code == 201, r.text


def test_pop_nonce_in_sqlite_blocks_cross_process_replay():
    priv, pub = generate_pop_keypair()
    r = client.post("/agents", json={"agent_id": "pop_db_agent",
                                     "owner_id": "o1", "scopes": ["crm:read"],
                                     "pop_public_key": pub}, headers=ADMIN)
    secret = r.json()["client_secret"]
    token = _mint("pop_db_agent", secret).json()["access_token"]
    import jwt as pyjwt
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    jti = pyjwt.decode(token, options={"verify_signature": False})["jti"]
    ts = int(time.time())
    sig = Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv)).sign(
        f"POST\n/oauth/verify\n{jti}\n{ts}\nshared-nonce".encode())
    headers = {"Authorization": f"Bearer {token}",
               "X-Scopr-PoP": base64.b64encode(sig).decode(),
               "X-Scopr-PoP-Timestamp": str(ts),
               "X-Scopr-PoP-Nonce": "shared-nonce"}
    # Simulate another worker process having already seen this nonce.
    with main.get_db() as conn:
        conn.execute("INSERT INTO pop_nonces VALUES (?,?,?)",
                     ("pop_db_agent", "shared-nonce", ts + 60))
        conn.commit()
    assert client.post("/oauth/verify", headers=headers).status_code == 401


def test_probe_private_resolution_blocked():
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))]
    with patch.object(main.socket, "getaddrinfo", return_value=infos):
        r = main._run_verification_check(
            {"type": "http_status", "url": "http://rebind.example/", "equals": 200})
    assert r["passed"] is False and "non-public" in r["observed"]


def test_probe_pins_checked_ip_no_second_resolution():
    calls = []

    def fake_getaddrinfo(host, port, proto=0):
        calls.append(host)
        # Second resolution would rebind to private; must never happen.
        ip = "93.184.216.34" if len(calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    seen = {}

    class FakeConn:
        sock = None

        def __init__(self, ip, port, timeout=None):
            seen["ip"] = ip

        def connect(self):
            pass

        def request(self, method, path, headers=None):
            seen["host"] = headers["Host"]

        def getresponse(self):
            class R:
                status = 200

                def __init__(self):
                    self._sent = False

                def read(self, n=-1):
                    if self._sent:
                        return b""
                    self._sent = True
                    return b"ok"
            return R()

        def close(self):
            pass

    with patch.object(main.socket, "getaddrinfo", fake_getaddrinfo), \
            patch.object(main.http.client, "HTTPConnection", FakeConn):
        status, _ = main._probe_http("http://rebind.example/path")
    assert status == 200
    assert calls == ["rebind.example"]  # resolved exactly once
    assert seen == {"ip": "93.184.216.34", "host": "rebind.example"}


def test_probe_mixed_public_private_blocked():
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80)),
             (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 80))]
    with patch.object(main.socket, "getaddrinfo", return_value=infos):
        r = main._run_verification_check(
            {"type": "http_status", "url": "http://mixed.example/", "equals": 200})
    assert r["passed"] is False


def test_signed_audit_line(monkeypatch, capsys):
    monkeypatch.setenv("SCOPR_AUDIT_SIGNING_KEY", "shared-test-key")
    monkeypatch.setenv("SCOPR_AUDIT_STDOUT", "true")
    main.log_audit_event("rl_agent", "token_issued", "Minted", scope="crm:read")
    rec = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rec["sig_alg"] == "hmac-sha256"
    unsigned = {k: v for k, v in rec.items() if k not in ("sig", "sig_alg")}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode()
    expected = hmac.new(b"shared-test-key", canonical, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(rec["sig"], expected)


def test_unsigned_audit_line_without_key(monkeypatch, capsys):
    monkeypatch.delenv("SCOPR_AUDIT_SIGNING_KEY", raising=False)
    monkeypatch.setenv("SCOPR_AUDIT_STDOUT", "true")
    main.log_audit_event("rl_agent", "token_issued", "Minted")
    rec = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert "sig" not in rec
