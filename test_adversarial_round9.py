# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 9 (2 Jan 2027) regression tests.

Probe: 20 attacks, 10 VULN. Percent-encoded Cf/fullwidth resource
spellings, alias spellings (https/gh:/drive/UNC/~/8.3), reserved
agent_ids + receipt pollution, malformed JWT claim types, duplicate
credential headers, unauthenticated docs, UTF-16/32 duplicate-key
bypass, deep-nesting 500, contract budget spent on scope-denied
actions, and revoke/claim idempotency.
"""
import asyncio
import base64
import json
import os
import time
import uuid

os.environ.setdefault("SCOPR_JWT_SECRET",
                      "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY",
                      "super_secure_admin_key_for_testing_purposes")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

import scopr.server.main as main

client = TestClient(main.app, raise_server_exceptions=False)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}


@pytest.fixture(autouse=True)
def _fresh():
    main.init_db()
    main._RATE_COUNTERS.clear()
    yield
    main._RATE_COUNTERS.clear()


def _uniq():
    return uuid.uuid4().hex[:10]


def _agent(owner=None, scopes=("github:repo:write", "db:read"), **kw):
    aid = f"r9_{_uniq()}"
    body = {"agent_id": aid, "owner_id": owner or f"o_{_uniq()}",
            "scopes": list(scopes)}
    body.update(kw)
    r = client.post("/agents", json=body, headers=ADMIN)
    assert r.status_code == 201, r.text
    return aid, r.json()["client_secret"]


def _claim(aid, secret, resource, intent="edit the file", mode="write"):
    return client.post(
        "/claims",
        json={"agent_id": aid, "resource": resource,
              "intent": intent, "mode": mode},
        headers={"X-Agent-Secret": secret})


def _mint(aid, secret, scope="github:repo:write", **params):
    return client.post(
        "/oauth/token",
        params={"agent_id": aid, "requested_scope": scope, **params},
        headers={"X-Agent-Secret": secret})


def _verify(token):
    return client.post("/oauth/verify",
                       headers={"Authorization": f"Bearer {token}"})


# --- 1. percent-encoded Cf/fullwidth spellings ------------------------------

@pytest.mark.parametrize("attack", [
    "repo:acme/{u}/src/sec%E2%80%8Bret.py",       # encoded ZWSP (Cf)
    "repo%EF%BC%9Aacme/{u}/src/secret.py",        # encoded fullwidth colon
    "repo:acme/{u}/src/%EF%BD%93ecret.py",        # encoded fullwidth s
    "repo:acme/{u}/src/sec%C2%ADret.py",          # encoded soft hyphen
    "repo:acme/{u}/src/sec%E2%81%A0ret.py",       # encoded word joiner
    "repo:acme/{u}/src/sec%252525E2%25252580%2525258Bret.py",  # nested
])
def test_percent_encoded_spellings_conflict_with_holder(attack):
    u = _uniq()
    a, sa = _agent()
    b, sb = _agent()
    assert _claim(a, sa, f"repo:acme/{u}/src/secret.py").status_code == 201
    assert _claim(b, sb, attack.format(u=u)).status_code == 409


# --- 2. alias spellings ------------------------------------------------------

@pytest.mark.parametrize("holder,attack", [
    ("repo:acme/{u}/src/secret.py",
     "https://github.com/acme/{u}/src/secret.py"),
    ("repo:acme/{u}/src/secret.py",
     "https://gitlab.com/acme/{u}/src/secret.py"),
    ("repo:acme/{u}/src/secret.py", "gh:acme/{u}/src/secret.py"),
    ("file:c/users/alice/{u}/secret.py",
     "C:\\Users\\Alice\\{u}\\Secret.py"),
    ("file:/srv/share/{u}/secret.py", "\\\\srv\\share\\{u}\\secret.py"),
])
def test_alias_spellings_conflict_with_holder(holder, attack):
    u = _uniq()
    a, sa = _agent()
    b, sb = _agent()
    assert _claim(a, sa, holder.format(u=u)).status_code == 201
    assert _claim(b, sb, attack.format(u=u)).status_code == 409


@pytest.mark.parametrize("resource", [
    "~/secret.py", "~alice/secret.py", "file:~/secret.py",
    "repo:acme/app/SECRET~1.PY", "secret~1.py",
])
def test_tilde_and_83_claims_rejected(resource):
    a, sa = _agent()
    r = _claim(a, sa, resource)
    assert r.status_code == 400, r.text
    assert r.json()["detail"]["verdict"] == "claim_unresolvable"
    # Normalisation itself stays total (replay cannot crash on it).
    assert main._normalize_resource(resource)


def test_alias_normalisation_no_overconflict():
    a, sa = _agent()
    b, sb = _agent()
    u = _uniq()
    assert _claim(a, sa, f"repo:acme/{u}/dir/secret.py").status_code == 201
    assert _claim(b, sb, f"repo:acme/{u}/dir0/secret.py").status_code == 201


# --- 3. reserved agent_ids ---------------------------------------------------

@pytest.mark.parametrize("rid", ["admin", "unknown", "scopr", "system",
                                 "tripwr", "witnesr", "Admin", "UNKNOWN"])
def test_reserved_agent_ids_rejected(rid):
    r = client.post("/agents", headers=ADMIN, json={
        "agent_id": rid, "owner_id": "o1", "scopes": ["db:read"]})
    assert r.status_code == 422, r.text


def test_garbage_token_denial_not_in_real_receipt():
    aid, _secret = _agent(scopes=("db:read",))
    rc = client.post("/contracts", headers=ADMIN, json={
        "agent_id": aid, "intent": "job", "scopes": ["db:read"],
        "limits": {}, "max_actions": 5})
    assert rc.status_code == 201, rc.text
    cid = rc.json()["contract_id"]
    assert _verify("not-a-real-token").status_code == 401
    receipt = client.get(f"/contracts/{cid}/receipt",
                         headers=ADMIN).json()
    assert not [e for e in receipt["audit_events"]
                if e["event_type"] == "token_rejected"]


# --- 4. JWT claim types ------------------------------------------------------

def _signed(payload):
    try:
        return pyjwt.encode(payload, main.JWT_SECRET, algorithm="HS256")
    except TypeError:
        # PyJWT refuses to ENCODE iss as an int; craft + HMAC by hand.
        import hashlib
        import hmac as _hmac

        def b64u(obj):
            return base64.urlsafe_b64encode(
                json.dumps(obj).encode()).rstrip(b"=").decode()

        signing_input = f"{b64u({'alg': 'HS256', 'typ': 'JWT'})}.{b64u(payload)}"
        sig = base64.urlsafe_b64encode(_hmac.new(
            main.JWT_SECRET.encode(), signing_input.encode(),
            hashlib.sha256).digest()).rstrip(b"=").decode()
        return f"{signing_input}.{sig}"


@pytest.mark.parametrize("mutate", [
    {"exp": str(int(time.time()) + 600)},
    {"iat": str(int(time.time()))},
    {"exp": True},
    {"aud": ["scopr-resource", "evil"]},
    {"aud": 42},
    {"iss": 42},
    {"owner": {"x": 1}},
    {"contract_id": ""},
    {"contract_id": 42},
    {"cnf": "not-a-dict"},
    {"cnf": {"jkt": 42}},
])
def test_malformed_jwt_claim_types_rejected(mutate):
    aid, secret = _agent()
    token = _mint(aid, secret).json()["access_token"]
    assert _verify(token).status_code == 200
    payload = pyjwt.decode(token, options={"verify_signature": False})
    payload.update(mutate)
    assert _verify(_signed(payload)).status_code == 401


def test_cnf_string_on_pop_agent_is_401_not_500():
    priv = Ed25519PrivateKey.generate()
    pub = base64.b64encode(priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).decode()
    aid, secret = _agent(pop_public_key=pub)
    token = _mint(aid, secret).json()["access_token"]
    payload = pyjwt.decode(token, options={"verify_signature": False})
    payload["cnf"] = "not-a-dict"
    assert _verify(_signed(payload)).status_code == 401


# --- 5. duplicate credential headers -----------------------------------------

async def _raw(method, path, headers, body=b""):
    scope = {"type": "http", "http_version": "1.1", "method": method,
             "scheme": "http", "path": path, "raw_path": path.encode(),
             "query_string": b"", "root_path": "",
             "headers": [(k.lower().encode(), v.encode())
                         for k, v in headers],
             "client": ("testclient", 50000), "server": ("test", 80)}
    sent = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(msg):
        sent.append(msg)

    await main.app(scope, receive, send)
    return next(m["status"] for m in sent
                if m["type"] == "http.response.start")


def test_duplicate_credential_headers_rejected():
    aid, secret = _agent()
    token = _mint(aid, secret).json()["access_token"]
    cases = [
        ("POST", "/oauth/verify",
         [("Authorization", f"Bearer {token}"),
          ("Authorization", "Bearer garbage")], b""),
        ("POST", "/oauth/verify",
         [("Authorization", "Bearer garbage"),
          ("Authorization", f"Bearer {token}")], b""),
        ("GET", f"/agents/{aid}",
         [("X-Admin-Key", main.ADMIN_KEY),
          ("X-Admin-Key", "wrong")], b""),
        ("POST", "/claims",
         [("X-Agent-Secret", secret), ("X-Agent-Secret", "wrong"),
          ("Content-Type", "application/json")],
         json.dumps({"agent_id": aid,
                     "resource": f"repo:acme/{_uniq()}/f.py",
                     "intent": "edit", "mode": "write"}).encode()),
    ]
    for method, path, headers, body in cases:
        assert asyncio.run(_raw(method, path, headers, body)) == 400


# --- 6. docs surface ---------------------------------------------------------

@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_not_served(path):
    assert client.get(path).status_code == 404


# --- 7. non-UTF-8 bodies -----------------------------------------------------

@pytest.mark.parametrize("enc", ["utf-16", "utf-32"])
def test_utf16_32_bodies_rejected(enc):
    aid, secret = _agent()
    dup = ('{"agent_id":"%s","agent_id":"other",'
           '"resource":"repo:acme/%s/f.py","intent":"edit","mode":"write"}'
           % (aid, _uniq()))
    single = json.dumps({"agent_id": aid,
                         "resource": f"repo:acme/{_uniq()}/f.py",
                         "intent": "edit", "mode": "write"})
    for payload in (dup, single):
        r = client.post("/claims", content=payload.encode(enc), headers={
            "X-Agent-Secret": secret,
            "Content-Type": f"application/json; charset={enc}"})
        assert r.status_code == 422, r.text


def test_bom_and_charset_label_rejected_utf8_ok():
    aid, secret = _agent()
    body = json.dumps({"agent_id": aid,
                       "resource": f"repo:acme/{_uniq()}/f.py",
                       "intent": "edit", "mode": "write"}).encode()
    r = client.post("/claims", content=b"\xef\xbb\xbf" + body, headers={
        "X-Agent-Secret": secret, "Content-Type": "application/json"})
    assert r.status_code == 422
    r = client.post("/claims", content=body, headers={
        "X-Agent-Secret": secret,
        "Content-Type": "application/json; charset=utf-16"})
    assert r.status_code == 422
    r = client.post("/claims", content=body, headers={
        "X-Agent-Secret": secret,
        "Content-Type": "application/json; charset=utf-8"})
    assert r.status_code == 201, r.text


# --- 8. deep nesting ---------------------------------------------------------

def test_deep_nesting_422_not_500():
    aid, secret = _agent()
    deep = ('{"agent_id":"%s","resource":"repo:acme/%s/f.py",'
            '"intent":"edit","mode":"write","x":%s%s}'
            % (aid, _uniq(), "[" * 2000, "]" * 2000)).encode()
    r = client.post("/claims", content=deep, headers={
        "X-Agent-Secret": secret, "Content-Type": "application/json"})
    assert r.status_code == 422, r.text


def test_brackets_inside_strings_are_not_depth():
    aid, secret = _agent()
    r = _claim(aid, secret, f"repo:acme/{_uniq()}/f.py",
               intent="edit " + "[" * 200)
    assert r.status_code == 201, r.text


# --- 9. budget only spent when scope passes ----------------------------------

def _contract(aid, scopes, max_actions):
    rc = client.post("/contracts", headers=ADMIN, json={
        "agent_id": aid, "intent": "job", "scopes": list(scopes),
        "limits": {}, "max_actions": max_actions})
    assert rc.status_code == 201, rc.text
    return rc.json()["contract_id"]


def test_scope_denied_action_does_not_spend_budget():
    aid, secret = _agent()
    cid = _contract(aid, ("db:read", "github:repo:write"), 1)
    token = _mint(aid, secret, "db:read",
                  contract_id=cid).json()["access_token"]
    r = client.post("/resource/github/commit",
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
    contract = client.get(f"/contracts/{cid}", headers=ADMIN).json()
    assert contract["actions_used"] == 0
    # /oauth/verify spending budget is the documented semantics:
    # the one action is still there, and verify spends it.
    assert _verify(token).status_code == 200
    assert _verify(token).status_code == 401


def test_correct_scope_action_spends_budget():
    aid, secret = _agent()
    cid = _contract(aid, ("github:repo:write",), 1)
    token = _mint(aid, secret, "github:repo:write",
                  contract_id=cid).json()["access_token"]
    r = client.post("/resource/github/commit",
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    contract = client.get(f"/contracts/{cid}", headers=ADMIN).json()
    assert contract["actions_used"] == 1


# --- 10. idempotency ---------------------------------------------------------

def test_double_revoke_does_not_bump_token_version():
    aid, secret = _agent()
    r1 = client.post(f"/agents/{aid}/revoke", headers=ADMIN)
    assert r1.status_code == 200 and r1.json()["already_revoked"] is False
    version = client.get(f"/agents/{aid}",
                         headers=ADMIN).json()["token_version"]
    r2 = client.post(f"/agents/{aid}/revoke", headers=ADMIN)
    assert r2.status_code == 200 and r2.json()["already_revoked"] is True
    assert client.get(f"/agents/{aid}",
                      headers=ADMIN).json()["token_version"] == version
    # Reactivation + fresh mint still works after the duplicate revoke.
    client.post(f"/agents/{aid}/reactivate", headers=ADMIN)
    token = _mint(aid, secret).json()["access_token"]
    assert _verify(token).status_code == 200


def test_same_agent_claim_retry_returns_existing_claim():
    aid, secret = _agent()
    resource = f"repo:acme/{_uniq()}/f.py"
    r1 = _claim(aid, secret, resource)
    r2 = _claim(aid, secret, resource)
    assert r1.status_code == r2.status_code == 201
    assert r1.json()["claim_id"] == r2.json()["claim_id"]
    assert r2.json()["idempotent_replay"] is True
    assert r2.json()["expires_at"] == r1.json()["expires_at"]


def test_cross_agent_duplicate_session_unchanged():
    owner = f"o_{_uniq()}"
    a, sa = _agent(owner=owner)
    b, sb = _agent(owner=owner)
    resource = f"repo:acme/{_uniq()}/f.py"
    assert _claim(a, sa, resource).status_code == 201
    r = _claim(b, sb, resource)
    assert r.status_code == 409
    assert r.json()["detail"]["verdict"] == "duplicate_session"
