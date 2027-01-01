# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

"""Authorize MCP tool calls with Scopr scopes.

Map each MCP tool name to the Scopr scope it requires. A call is only
forwarded to the real tool handler after Scopr issues and verifies a
token for exactly that agent and scope. Denied calls never reach the tool.
"""
import functools
import inspect
from typing import Any, Callable, Dict

class McpGuard:
    def __init__(self, client, agent_id: str, tool_scopes: Dict[str, str],
                 contract_id: str | None = None):
        # Fail fast on a misconfigured map: an empty/blank scope would
        # mint-attempt on every call and fail confusingly at runtime
        # instead of at wiring time.
        if not isinstance(agent_id, str) or not agent_id:
            raise ValueError("agent_id must be a non-empty string")
        for tool, scope in dict(tool_scopes).items():
            if not isinstance(tool, str) or not tool \
                    or not isinstance(scope, str) or not scope.strip():
                raise ValueError(
                    "tool_scopes must map non-empty tool names to "
                    "non-empty scope strings")
        self.client = client
        self.agent_id = agent_id
        self.tool_scopes = dict(tool_scopes)
        self.contract_id = contract_id

    def scope_for(self, tool_name: str) -> str:
        if not isinstance(tool_name, str) or tool_name not in self.tool_scopes:
            raise PermissionError(f"Scopr MCP Guard: no scope mapped for tool '{tool_name}' (fail closed)")
        return self.tool_scopes[tool_name]

    def authorize(self, tool_name: str) -> dict:
        scope = self.scope_for(tool_name)
        # Prefer a fresh cached token: minting per tool call burns
        # the per-agent mint rate limit (300/min) under sustained
        # MCP load. Verification still happens on every call.
        get_cached = getattr(self.client, "get_token_cached", None)
        if get_cached is not None:
            token = get_cached(self.agent_id, scope,
                               contract_id=self.contract_id)
        elif self.contract_id:
            # Only pass contract_id when set, so duck-typed clients
            # with the older get_token(agent, scope) signature keep
            # working.
            token = self.client.get_token(self.agent_id, scope,
                                          contract_id=self.contract_id)
        else:
            token = self.client.get_token(self.agent_id, scope)
        verified = self.client.verify_token(token)
        if not isinstance(verified, dict) \
                or verified.get("agent_id") != self.agent_id \
                or verified.get("granted_scope") != scope:
            raise PermissionError("Scopr MCP Guard: token agent/scope mismatch")
        return verified

    def wrap(self, tool_name: str, handler: Callable[..., Any]) -> Callable[..., Any]:
        # Async handlers get an async wrapper: previously the sync
        # wrapper authorized (spending contract budget) and returned
        # a bare coroutine -- frameworks checking iscoroutinefunction
        # mis-wired it, and budget was spent even if never awaited.
        # Note authorize() itself is sync HTTP; in an async server it
        # blocks the event loop for its duration (documented
        # residual -- run the guard in a threadpool executor there).
        # Callable objects with async __call__ are async handlers too:
        # iscoroutinefunction(instance) is False, so they got the sync
        # wrapper and budget was spent before any await.
        if inspect.iscoroutinefunction(handler) or \
                inspect.iscoroutinefunction(getattr(handler, "__call__", None)):
            @functools.wraps(handler)
            async def guarded_async(*args, **kwargs):
                self.authorize(tool_name)
                return await handler(*args, **kwargs)
            return guarded_async

        @functools.wraps(handler)
        def guarded(*args, **kwargs):
            self.authorize(tool_name)
            return handler(*args, **kwargs)
        return guarded

    def wrap_tools(self, handlers: Dict[str, Callable[..., Any]]) -> Dict[str, Callable[..., Any]]:
        # Fail at wiring time, not first call: an unmapped tool in the
        # batch is a configuration error the operator should see at
        # startup (it already failed closed at call time).
        for name in handlers:
            self.scope_for(name)
        return {name: self.wrap(name, fn) for name, fn in handlers.items()}
