# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Proof-of-possession tokens (v0.3.2): a stolen token alone is useless."""
import base64
import os
import tempfile
import time

os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")

import scopr.server.main as main
from fastapi.testclient import TestClient
from scopr.sdk.scopr_sdk import ScoprClient, generate_pop_keypair

client = TestClient(main.app)


import pytest


@pytest.fixture(autouse=True)
def _fresh_tables():
    main.init_db()
    with main.get_db() as conn:
        conn.execute("DELETE FROM agent_scopes")
        conn.execute("DELETE FROM agents WHERE agent_id IN ('pop_agent','legacy_agent','sdk_agent')")
        conn.commit()
    with main.get_db() as conn:
        conn.execute("DELETE FROM pop_nonces")
        conn.commit()
    yield
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}


def _provision(agent_id, pop_public_key=None):
    body = {"agent_id": agent_id, "owner_id": "owner_1", "scopes": ["crm:read"]}
    if pop_public_key:
        body["pop_public_key"] = pop_public_key
    r = client.post("/agents", json=body, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()


def _mint(agent_id, secret):
    r = client.post("/oauth/token", params={"agent_id": agent_id, "requested_scope": "crm:read"},
                    headers={"X-Agent-Secret": secret})
    assert r.status_code == 200, r.text
    return r.json()


def _sign(priv_b64, path, token, nonce="nonce-1", ts=None):
    import jwt as pyjwt
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    jti = pyjwt.decode(token, options={"verify_signature": False})["jti"]
    ts = ts or int(time.time())
    msg = f"POST\n{path}\n{jti}\n{ts}\n{nonce}".encode()
    sig = Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64)).sign(msg)
    return {"X-Scopr-PoP": base64.b64encode(sig).decode(),
            "X-Scopr-PoP-Timestamp": str(ts), "X-Scopr-PoP-Nonce": nonce}


def test_pop_bound_token_requires_signature():
    priv, pub = generate_pop_keypair()
    created = _provision("pop_agent", pub)
    assert created["pop_required"] is True
    minted = _mint("pop_agent", created["client_secret"])
    assert minted["pop_required"] is True
    token = minted["access_token"]

    # Stolen token, no key: rejected.
    r = client.post("/oauth/verify", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401

    # Wrong key: rejected.
    wrong_priv, _ = generate_pop_keypair()
    r = client.post("/oauth/verify", headers={"Authorization": f"Bearer {token}",
                                              **_sign(wrong_priv, "/oauth/verify", token)})
    assert r.status_code == 401

    # Right key: accepted, and the same proof cannot be replayed.
    headers = {"Authorization": f"Bearer {token}", **_sign(priv, "/oauth/verify", token)}
    r = client.post("/oauth/verify", headers=headers)
    assert r.status_code == 200 and r.json()["pop_verified"] is True
    r = client.post("/oauth/verify", headers=headers)
    assert r.status_code == 401  # nonce replay

    # Stale proof: rejected.
    r = client.post("/oauth/verify", headers={"Authorization": f"Bearer {token}",
                                              **_sign(priv, "/oauth/verify", token, nonce="n2",
                                                      ts=int(time.time()) - 3600)})
    assert r.status_code == 401


def test_register_pop_key_invalidates_bearer_tokens():
    created = _provision("legacy_agent")
    token = _mint("legacy_agent", created["client_secret"])["access_token"]
    # Legacy bearer flow still works before a key is registered.
    assert client.post("/oauth/verify", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    priv, pub = generate_pop_keypair()
    r = client.post("/agents/legacy_agent/pop-key", json={"public_key": pub}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["pop_required"] is True
    # Old bearer token is dead (token_version bumped).
    assert client.post("/oauth/verify", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    # New token needs the signature.
    token2 = _mint("legacy_agent", created["client_secret"])["access_token"]
    assert client.post("/oauth/verify", headers={"Authorization": f"Bearer {token2}"}).status_code == 401
    ok = client.post("/oauth/verify", headers={"Authorization": f"Bearer {token2}",
                                               **_sign(priv, "/oauth/verify", token2)})
    assert ok.status_code == 200


def test_sdk_signs_proof_automatically():
    priv, pub = generate_pop_keypair()
    created = _provision("sdk_agent", pub)
    sdk = ScoprClient(base_url="http://testserver", agent_secret=created["client_secret"],
                      pop_private_key=priv)
    # TestClient speaks requests-like API; strip requests-only kwargs.
    sdk.session = __import__('types').SimpleNamespace(
        post=lambda url, **kw: client.post(url, **{
            k: v for k, v in kw.items()
            if k not in ('timeout', 'allow_redirects')}))
    token = sdk.get_token("sdk_agent", "crm:read")
    assert sdk.verify_token(token)["pop_verified"] is True
