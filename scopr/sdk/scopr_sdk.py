# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import contextlib
import functools
import inspect
import math
from typing import Any, Callable, Dict, Optional, Tuple
import requests
import base64
import secrets as _secrets
import time
from urllib.parse import quote as _quote, urlparse as _urlparse


def _validate_timeout(timeout):
    """Reject timeout misuse at construction, not mid-flight.

    timeout=None (requests: wait forever), 0, negative, inf/nan and
    strings were all accepted and only blew up -- or hung the agent
    forever on a stalled server -- at first request. A hung referee
    client is a hung agent; fail fast with a clear error instead.
    Accepts a positive finite number or (connect, read) tuple."""
    def _ok(value):
        return isinstance(value, (int, float)) \
            and not isinstance(value, bool) \
            and math.isfinite(value) and value > 0
    if _ok(timeout):
        return timeout
    if isinstance(timeout, tuple) and len(timeout) == 2 \
            and all(_ok(v) for v in timeout):
        return timeout
    raise ValueError(
        "timeout must be a positive finite number of seconds "
        "(or a (connect, read) tuple); None/0/inf would hang forever")


def generate_pop_keypair():
    """Generate an Ed25519 proof-of-possession keypair.

    Returns (private_key_b64, public_key_b64) as base64 raw bytes. Register
    the public key at provisioning (or via register_pop_key); keep the
    private key with the agent process and pass it to
    ScoprClient(pop_private_key=...). Tokens then cannot be replayed by
    anyone who steals the token but not the key.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()


class ScoprClient:
    """Client for one agent identity.

    Marathon 2027: every request sets allow_redirects=False. requests
    strips Authorization on cross-host redirects but not custom
    X-Agent-Secret / X-Admin-Key headers, so a redirecting (or
    compromised/MITM'd) endpoint could harvest those secrets.

    Since v0.3.0 the SDK authenticates with the agent's own secret
    (``agent_secret``), issued once at provisioning. It deliberately never
    holds the global admin key: a compromised agent process can only ever
    mint tokens for itself, within its own granted scopes.

    Admin operations (provisioning, revocation) take the admin key as an
    explicit argument so it is never stored on the client.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        agent_secret: Optional[str] = None,
        timeout: float = 5.0,
        admin_key: Optional[str] = None,
        pop_private_key: Optional[str] = None,
    ):
        # Reject credential-bearing / ambiguous base URLs: userinfo
        # (http://expected@evil/), query and fragment have no place in
        # an authority endpoint that receives agent/admin secrets.
        _parsed = _urlparse(base_url) if isinstance(base_url, str) else None
        try:
            _port_ok = _parsed is not None and (
                _parsed.port is None or 1 <= _parsed.port <= 65535)
        except ValueError:
            _port_ok = False
        if not _port_ok or _parsed.scheme not in ("http", "https") \
                or not _parsed.hostname or _parsed.username \
                or _parsed.password or _parsed.query or _parsed.fragment:
            raise ValueError(
                "base_url must be http(s)://host[:port][/path] with no "
                "credentials, query or fragment")
        self.base_url = base_url.rstrip("/")
        self.agent_secret = agent_secret
        if pop_private_key is not None:
            # Validate now: a malformed key previously raised a raw
            # binascii/ValueError from inside the first verify call.
            try:
                _raw = base64.b64decode(pop_private_key, validate=True)
            except Exception:
                _raw = b""
            if len(_raw) != 32:
                raise ValueError(
                    "pop_private_key must be base64 of 32 raw Ed25519 "
                    "private-key bytes (see generate_pop_keypair)")
        self.pop_private_key = pop_private_key
        self.timeout = _validate_timeout(timeout)
        # Deprecated (pre-v0.3.0): accepted for compatibility but never sent.
        # Token minting now requires the per-agent secret.
        self._deprecated_admin_key = admin_key
        self._cached_tokens: Dict[Tuple[str, str, Optional[str]], str] = {}
        self._cached_token_lifetimes: Dict[Tuple[str, str, Optional[str]], int] = {}
        self.session = requests.Session()

    def _detail(self, response) -> str:
        # Truncated: a compromised/misbehaving endpoint returning a
        # multi-MB error body must not land whole in exceptions/logs.
        try:
            detail = response.json().get("detail", response.text)
        except Exception:
            detail = response.text
        return str(detail)[:500]

    def _post_retry_429(self, url, timeout=None, **kwargs):
        """POST with bounded retry on 429 only.

        Only for calls where a 429 provably means 'not applied'
        (done-claim concurrency bound, heartbeat, release): the
        server rejects before reserving/applying anything, so a
        retry cannot double-apply. Never used for claim creation or
        token verify, where a retry could duplicate work or spend
        contract budget twice. Retry-After is honoured but capped;
        at most 3 attempts total."""
        for attempt in range(3):
            response = self.session.post(
                url, timeout=self.timeout if timeout is None else timeout,
                allow_redirects=False, **kwargs)
            if response.status_code != 429 or attempt == 2:
                return response
            try:
                delay = float(response.headers.get("Retry-After", 1))
            except (TypeError, ValueError, AttributeError):
                delay = 1.0
            time.sleep(max(0.05, min(delay, 5.0)))
        return response  # pragma: no cover

    def get_token(self, agent_id: str, scope: str, expires_in_minutes: int = 15, contract_id: str | None = None) -> str:
        if not self.agent_secret:
            raise PermissionError(
                "Scopr Auth Failed: no agent_secret configured. Provision the agent "
                "and pass its client_secret to ScoprClient(agent_secret=...)."
            )
        response = self.session.post(
            f"{self.base_url}/oauth/token",
            params={
                "agent_id": agent_id,
                "requested_scope": scope,
                "expires_in_minutes": expires_in_minutes,
                **({"contract_id": contract_id} if contract_id else {}),
            },
            headers={"X-Agent-Secret": self.agent_secret},
            timeout=self.timeout, allow_redirects=False,
        )

        if response.status_code != 200:
            raise PermissionError(f"Scopr Auth Failed: {self._detail(response)}")

        try:
            token = response.json()["access_token"]
        except Exception:
            token = None
        if not isinstance(token, str) or not token:
            raise PermissionError(
                "Scopr Auth Failed: malformed token response from server")
        # Cache key includes contract: a token minted under contract A
        # must never be reused (spending A's budget) for other work.
        self._cached_tokens[(agent_id, scope, contract_id)] = token
        self._cached_token_lifetimes[(agent_id, scope, contract_id)] = \
            expires_in_minutes
        return token

    def _cached_token_fresh(self, agent_id, scope, contract_id=None):
        """Cached token if it still has >30s of life, else None.

        The cache previously never checked expiry: execute_action
        POSTed the action with a dead token first (a doomed,
        potentially non-idempotent request) and only then reminted.
        exp is read unverified -- it only decides cache freshness;
        the server still verifies the token itself."""
        token = self._cached_tokens.get((agent_id, scope, contract_id))
        if not token:
            return None
        try:
            import jwt as _jwt
            exp = _jwt.decode(token, options={
                "verify_signature": False, "verify_exp": False})["exp"]
            if not isinstance(exp, (int, float)) \
                    or exp - time.time() <= 30:
                return None
        except Exception:
            return None
        return token

    def get_token_cached(self, agent_id: str, scope: str,
                         expires_in_minutes: int = 15,
                         contract_id: str | None = None) -> str:
        """Reuse a fresh cached token instead of minting per call.

        protect()/McpGuard minting on every tool call burns the
        per-agent mint rate limit (300/min) under sustained load and
        churns the audit log; the token is still verified server-side
        on every use, so caching weakens nothing."""
        # A token minted for a longer lifetime must not be handed to
        # a caller who asked for a shorter one (it may be passed to
        # a less-trusted tool): remint on lifetime mismatch.
        minted_for = self._cached_token_lifetimes.get(
            (agent_id, scope, contract_id))
        token = self._cached_token_fresh(agent_id, scope, contract_id)
        if token and minted_for in (None, expires_in_minutes):
            return token
        return self.get_token(agent_id, scope,
                              expires_in_minutes=expires_in_minutes,
                              contract_id=contract_id)

    def _pop_headers(self, method: str, path: str, token: str) -> dict:
        """Sign METHOD\nPATH\nJTI\nTIMESTAMP\nNONCE with the agent's key."""
        if not self.pop_private_key:
            return {}
        import jwt as _jwt
        try:
            jti = _jwt.decode(
                token, options={"verify_signature": False,
                                "verify_exp": False})["jti"]
        except Exception:
            raise PermissionError(
                "Scopr Verification Failed: malformed token "
                "(cannot sign proof-of-possession)")
        ts = int(time.time())
        nonce = _secrets.token_urlsafe(16)
        message = f"{method}\n{path}\n{jti}\n{ts}\n{nonce}".encode()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(self.pop_private_key))
        return {
            "X-Scopr-PoP": base64.b64encode(key.sign(message)).decode(),
            "X-Scopr-PoP-Timestamp": str(ts),
            "X-Scopr-PoP-Nonce": nonce,
        }

    def verify_token(self, token: str) -> dict:
        headers = {"Authorization": f"Bearer {token}", **self._pop_headers("POST", "/oauth/verify", token)}
        response = self.session.post(
            f"{self.base_url}/oauth/verify",
            headers=headers,
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code != 200:
            raise PermissionError(f"Scopr Verification Failed: {self._detail(response)}")
        return response.json()

    def execute_action(
        self,
        agent_id: str,
        scope: str,
        endpoint: str,
        payload: Optional[dict] = None,
        contract_id: Optional[str] = None,
    ) -> dict:
        # Round 7: reject traversal/query/fragment smuggling. The bearer
        # token (and PoP signature over the raw endpoint) must only ever
        # go to the exact local path the caller named — "/../agents/…",
        # "/%2e%2e/…" or "/oauth/verify?agent_id=…" are not that path.
        from urllib.parse import unquote as _unquote
        _decoded = _unquote(endpoint) if isinstance(endpoint, str) else ""
        if (not isinstance(endpoint, str) or not endpoint.startswith("/")
                or endpoint.startswith("//") or "\\" in endpoint
                or "://" in endpoint or "?" in endpoint or "#" in endpoint
                or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
                       for ch in endpoint)
                or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
                       or ch == "\\" for ch in _decoded)
                or ".." in _decoded.split("/")):
            raise ValueError("endpoint must be a local path like '/resource/...'")
        token = self._cached_token_fresh(agent_id, scope, contract_id)
        if not token:
            token = self.get_token(agent_id, scope, contract_id=contract_id)

        headers = {"Authorization": f"Bearer {token}", **self._pop_headers("POST", endpoint, token)}
        url = f"{self.base_url}{endpoint}"

        res = self.session.post(url, headers=headers, json=payload or {}, timeout=self.timeout, allow_redirects=False)

        if res.status_code == 401:
            token = self.get_token(agent_id, scope, contract_id=contract_id)
            headers = {"Authorization": f"Bearer {token}", **self._pop_headers("POST", endpoint, token)}
            res = self.session.post(url, headers=headers, json=payload or {}, timeout=self.timeout, allow_redirects=False)

        if res.status_code != 200:
            raise RuntimeError(
                f"Action blocked by Scopr policy: {self._detail(res)}")

        return res.json()

    def protect(self, agent_id: str, scope: str,
                contract_id: Optional[str] = None):
        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(func)

            def _authorize(kwargs):
                token = self.get_token_cached(agent_id, scope,
                                              contract_id=contract_id)
                verified = self.verify_token(token)
                # Defence in depth: never run the tool unless the verified
                # token is for exactly this agent and scope.
                if not isinstance(verified, dict) \
                        or verified.get("agent_id") != agent_id \
                        or verified.get("granted_scope") != scope:
                    raise PermissionError(
                        "Scopr Verification Failed: token agent/scope mismatch "
                        f"(expected {agent_id}/{scope}, got "
                        f"{verified.get('agent_id') if isinstance(verified, dict) else type(verified).__name__}/"
                        f"{verified.get('granted_scope') if isinstance(verified, dict) else '-'})"
                    )
                if "scopr_token" in sig.parameters:
                    kwargs["scopr_token"] = token
                if "scopr_auth" in sig.parameters:
                    kwargs["scopr_auth"] = verified

            # Async tools get an async wrapper (as in McpGuard): the
            # sync wrapper authorized -- spending contract budget --
            # at call time and returned a bare coroutine, so budget
            # was spent even if the coroutine was never awaited, and
            # frameworks checking iscoroutinefunction mis-wired it.
            if inspect.iscoroutinefunction(func) or \
                    inspect.iscoroutinefunction(
                        getattr(func, "__call__", None)):
                @functools.wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    _authorize(kwargs)
                    return await func(*args, **kwargs)
                return async_wrapper

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                _authorize(kwargs)
                return func(*args, **kwargs)

            return wrapper
        return decorator

    # --- Agent Referee: resource claims ---

    def claim_resource(self, agent_id: str, resource: str, intent: str,
                       mode: str = "write", ttl_seconds: int = 900) -> dict:
        """Claim a resource with a declared intent before acting on it.

        Raises PermissionError with the referee's stop-and-ask verdict if
        another agent holds a conflicting claim.
        """
        if not self.agent_secret:
            raise PermissionError("Scopr Auth Failed: no agent_secret configured.")
        response = self.session.post(
            f"{self.base_url}/claims",
            json={"agent_id": agent_id, "resource": resource, "intent": intent,
                  "mode": mode, "ttl_seconds": ttl_seconds},
            headers={"X-Agent-Secret": self.agent_secret},
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code == 409:
            raise PermissionError(f"Referee verdict stop_and_ask: {self._detail(response)}")
        if response.status_code != 201:
            raise PermissionError(f"Scopr claim failed: {self._detail(response)}")
        return response.json()

    def release_claim(self, agent_id: str, claim_id: str) -> dict:
        response = self._post_retry_429(
            f"{self.base_url}/claims/{_quote(claim_id, safe='')}/release",
            params={"agent_id": agent_id},
            headers={"X-Agent-Secret": self.agent_secret},
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr claim release failed: {self._detail(response)}")
        return response.json()

    def heartbeat_claim(self, agent_id: str, claim_id: str,
                        ttl_seconds: int = 900) -> dict:
        """Renew a claim while working. No heartbeat = claim lapses."""
        response = self._post_retry_429(
            f"{self.base_url}/claims/{_quote(claim_id, safe='')}/heartbeat",
            params={"agent_id": agent_id, "ttl_seconds": ttl_seconds},
            headers={"X-Agent-Secret": self.agent_secret},
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr heartbeat failed: {self._detail(response)}")
        return response.json()

    @contextlib.contextmanager
    def claims(self, agent_id: str, resource: str, intent: str,
               mode: str = "write", ttl_seconds: int = 900):
        """Claim, work, release — two lines:

            with client.claims("agent_1", "repo:o/r/pom.xml", "Fix build"):
                edit_the_file()
        """
        granted = self.claim_resource(agent_id, resource, intent,
                                      mode=mode, ttl_seconds=ttl_seconds)
        body_error = None
        try:
            yield granted
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            body_error = exc
            raise
        finally:
            try:
                self.release_claim(agent_id, granted["claim_id"])
            except Exception:
                if body_error is None:
                    raise
                # Release failure must not mask the real work error;
                # the claim lapses at TTL if release truly failed.

    def create_contract(self, admin_key: str, agent_id: str, intent: str,
                        scopes: list, limits: dict | None = None,
                        max_actions: int = 100, ttl_seconds: int = 86400) -> dict:
        """Admin: approve a job as a task contract the agent works under."""
        response = self.session.post(
            f"{self.base_url}/contracts",
            json={"agent_id": agent_id, "intent": intent, "scopes": scopes,
                  "limits": limits or {}, "max_actions": max_actions,
                  "ttl_seconds": ttl_seconds},
            headers={"X-Admin-Key": admin_key}, timeout=self.timeout, allow_redirects=False)
        if response.status_code != 201:
            raise RuntimeError(f"Scopr contract failed: {self._detail(response)}")
        return response.json()

    def claim_done(self, agent_id: str, contract_id: str,
                   timeout=None) -> dict:
        """Claim the contract job is done; referee verifies against reality.

        Probes can take ~10s (20 checks, 5s each, 10-way parallel),
        longer than the default 5s client timeout: a client-side
        timeout does NOT cancel verification server-side, and
        retrying burns another verdict slot. Pass timeout=30 for
        contracts with slow HTTP probes. A 429 (concurrency bound)
        is retried internally -- it is rejected before any verdict
        slot is reserved, so it cannot double-apply."""
        if timeout is not None:
            _validate_timeout(timeout)
        response = self._post_retry_429(
            f"{self.base_url}/contracts/{_quote(contract_id, safe='')}/done-claim",
            timeout=timeout,
            params={"agent_id": agent_id},
            headers={"X-Agent-Secret": self.agent_secret})
        if response.status_code != 200:
            raise RuntimeError(f"Scopr done-claim failed: {self._detail(response)}")
        return response.json()

    # --- Admin helpers (admin key passed explicitly, never stored) ---

    def health(self) -> dict:
        """Server liveness and version."""
        response = self.session.get(f"{self.base_url}/health",
                                    timeout=self.timeout, allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(f"Scopr health check failed: HTTP {response.status_code}")
        return response.json()

    def get_agent_status(self, admin_key: str, agent_id: str) -> dict:
        """Admin: agent status and granted scopes (no secret material)."""
        response = self.session.get(
            f"{self.base_url}/agents/{_quote(agent_id, safe='')}",
            headers={"X-Admin-Key": admin_key}, timeout=self.timeout, allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(
                f"Failed to fetch agent status: {self._detail(response)}")
        return response.json()

    def witnesr_seal_status(self, admin_key: str) -> dict:
        """Admin: Witnesr auto-sealing state (configured?, pending /
        sealed / failed counts, public key to pin). Sealing is off
        unless the server runs with SCOPR_WITNESR_DB + a signing key;
        done-claim responses also carry a witnesr_seal field."""
        response = self.session.get(
            f"{self.base_url}/admin/witnesr-seal/status",
            headers={"X-Admin-Key": admin_key}, timeout=self.timeout,
            allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(
                f"Failed to fetch Witnesr seal status: {self._detail(response)}")
        return response.json()

    def flush_witnesr_seals(self, admin_key: str) -> dict:
        """Admin: retry pending/failed Witnesr seals now (the server
        also retries in the background with backoff)."""
        response = self.session.post(
            f"{self.base_url}/admin/witnesr-seal/flush",
            headers={"X-Admin-Key": admin_key}, timeout=self.timeout,
            allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(
                f"Failed to flush Witnesr seals: {self._detail(response)}")
        return response.json()

    def provision_agent(self, admin_key: str, agent_id: str, owner_id: str, scopes=None, pop_public_key: Optional[str] = None) -> dict:
        """Provision an agent. The response contains its client_secret, shown once."""
        response = self.session.post(
            f"{self.base_url}/agents",
            json={"agent_id": agent_id, "owner_id": owner_id, "scopes": list(scopes or []), "pop_public_key": pop_public_key},
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code != 201:
            raise RuntimeError(f"Scopr provisioning failed: {self._detail(response)}")
        return response.json()

    def register_pop_key(self, admin_key: str, agent_id: str, public_key: str) -> dict:
        """Admin: bind an agent to a proof-of-possession public key.

        Invalidates previously minted tokens (token_version increment).
        """
        response = self.session.post(
            f"{self.base_url}/agents/{_quote(agent_id, safe='')}/pop-key",
            json={"public_key": public_key},
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr PoP key registration failed: {self._detail(response)}")
        return response.json()

    def rotate_secret(self, admin_key: str, agent_id: str) -> dict:
        response = self.session.post(
            f"{self.base_url}/agents/{_quote(agent_id, safe='')}/rotate-secret",
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr secret rotation failed: {self._detail(response)}")
        return response.json()

    def reactivate_agent(self, admin_key: str, agent_id: str) -> dict:
        response = self.session.post(
            f"{self.base_url}/agents/{_quote(agent_id, safe='')}/reactivate",
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr reactivation failed: {self._detail(response)}")
        return response.json()

    def revoke_agent(self, admin_key: str, agent_id: str) -> dict:
        """Instant kill-switch for an agent (admin only)."""
        response = self.session.post(
            f"{self.base_url}/agents/{_quote(agent_id, safe='')}/revoke",
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout, allow_redirects=False,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr revocation failed: {self._detail(response)}")
        self._cached_tokens = {k: v for k, v in self._cached_tokens.items() if k[0] != agent_id}
        self._cached_token_lifetimes = {k: v for k, v in self._cached_token_lifetimes.items() if k[0] != agent_id}
        return response.json()
