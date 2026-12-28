# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import functools
import inspect
from typing import Any, Callable, Dict, Optional, Tuple
import requests


class ScoprClient:
    """Client for one agent identity.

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
    ):
        self.base_url = base_url.rstrip("/")
        self.agent_secret = agent_secret
        self.timeout = timeout
        # Deprecated (pre-v0.3.0): accepted for compatibility but never sent.
        # Token minting now requires the per-agent secret.
        self._deprecated_admin_key = admin_key
        self._cached_tokens: Dict[Tuple[str, str], str] = {}
        self.session = requests.Session()

    def _detail(self, response) -> str:
        try:
            return response.json().get("detail", response.text)
        except Exception:
            return response.text

    def get_token(self, agent_id: str, scope: str, expires_in_minutes: int = 15) -> str:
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
            },
            headers={"X-Agent-Secret": self.agent_secret},
            timeout=self.timeout,
        )

        if response.status_code != 200:
            raise PermissionError(f"Scopr Auth Failed: {self._detail(response)}")

        data = response.json()
        token = data["access_token"]
        self._cached_tokens[(agent_id, scope)] = token
        return token

    def verify_token(self, token: str) -> dict:
        headers = {"Authorization": f"Bearer {token}"}
        response = self.session.post(
            f"{self.base_url}/oauth/verify",
            headers=headers,
            timeout=self.timeout,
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
    ) -> dict:
        token = self._cached_tokens.get((agent_id, scope))
        if not token:
            token = self.get_token(agent_id, scope)

        headers = {"Authorization": f"Bearer {token}"}
        url = f"{self.base_url}{endpoint}"

        res = self.session.post(url, headers=headers, json=payload or {}, timeout=self.timeout)

        if res.status_code == 401:
            token = self.get_token(agent_id, scope)
            headers = {"Authorization": f"Bearer {token}"}
            res = self.session.post(url, headers=headers, json=payload or {}, timeout=self.timeout)

        if res.status_code != 200:
            raise RuntimeError(f"Action blocked by Scopr policy: {res.text}")

        return res.json()

    def protect(self, agent_id: str, scope: str):
        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                token = self.get_token(agent_id, scope)
                verified = self.verify_token(token)

                # Defence in depth: never run the tool unless the verified
                # token is for exactly this agent and scope.
                if verified.get("agent_id") != agent_id or verified.get("granted_scope") != scope:
                    raise PermissionError(
                        "Scopr Verification Failed: token agent/scope mismatch "
                        f"(expected {agent_id}/{scope}, got "
                        f"{verified.get('agent_id')}/{verified.get('granted_scope')})"
                    )

                # Dynamically inject the verified context if the tool accepts it
                if "scopr_token" in sig.parameters:
                    kwargs["scopr_token"] = token
                if "scopr_auth" in sig.parameters:
                    kwargs["scopr_auth"] = verified

                return func(*args, **kwargs)

            return wrapper
        return decorator

    # --- Admin helpers (admin key passed explicitly, never stored) ---

    def health(self) -> dict:
        """Server liveness and version."""
        response = self.session.get(f"{self.base_url}/health",
                                    timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def get_agent_status(self, admin_key: str, agent_id: str) -> dict:
        """Admin: agent status and granted scopes (no secret material)."""
        response = self.session.get(
            f"{self.base_url}/agents/{agent_id}",
            headers={"X-Admin-Key": admin_key}, timeout=self.timeout)
        if response.status_code != 200:
            raise RuntimeError(
                f"Failed to fetch agent status: {self._detail(response)}")
        return response.json()

    def provision_agent(self, admin_key: str, agent_id: str, owner_id: str, scopes=None) -> dict:
        """Provision an agent. The response contains its client_secret, shown once."""
        response = self.session.post(
            f"{self.base_url}/agents",
            json={"agent_id": agent_id, "owner_id": owner_id, "scopes": list(scopes or [])},
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout,
        )
        if response.status_code != 201:
            raise RuntimeError(f"Scopr provisioning failed: {self._detail(response)}")
        return response.json()

    def rotate_secret(self, admin_key: str, agent_id: str) -> dict:
        response = self.session.post(
            f"{self.base_url}/agents/{agent_id}/rotate-secret",
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr secret rotation failed: {self._detail(response)}")
        return response.json()

    def reactivate_agent(self, admin_key: str, agent_id: str) -> dict:
        response = self.session.post(
            f"{self.base_url}/agents/{agent_id}/reactivate",
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr reactivation failed: {self._detail(response)}")
        return response.json()

    def revoke_agent(self, admin_key: str, agent_id: str) -> dict:
        """Instant kill-switch for an agent (admin only)."""
        response = self.session.post(
            f"{self.base_url}/agents/{agent_id}/revoke",
            headers={"X-Admin-Key": admin_key},
            timeout=self.timeout,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Scopr revocation failed: {self._detail(response)}")
        self._cached_tokens = {k: v for k, v in self._cached_tokens.items() if k[0] != agent_id}
        return response.json()
