import functools
import inspect
from typing import Any, Callable, Dict, Optional, Tuple
import requests

class ScoprClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        admin_key: Optional[str] = None,
        timeout: float = 5.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.admin_key = admin_key
        self.timeout = timeout
        self._cached_tokens: Dict[Tuple[str, str], str] = {}
        self.session = requests.Session()

    def get_token(self, agent_id: str, scope: str, expires_in_minutes: int = 15) -> str:
        headers = {"X-Admin-Key": self.admin_key} if self.admin_key else {}
        response = self.session.post(
            f"{self.base_url}/oauth/token",
            params={
                "agent_id": agent_id,
                "requested_scope": scope,
                "expires_in_minutes": expires_in_minutes,
            },
            headers=headers,
            timeout=self.timeout,
        )

        if response.status_code != 200:
            detail = response.json().get("detail", response.text)
            raise PermissionError(f"Scopr Auth Failed: {detail}")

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
            detail = response.json().get("detail", response.text)
            raise PermissionError(f"Scopr Verification Failed: {detail}")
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
    