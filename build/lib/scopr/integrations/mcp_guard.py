# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

"""Authorize MCP tool calls with Scopr scopes.

Map each MCP tool name to the Scopr scope it requires. A call is only
forwarded to the real tool handler after Scopr issues and verifies a
token for exactly that agent and scope. Denied calls never reach the tool.
"""
from typing import Any, Callable, Dict

class McpGuard:
    def __init__(self, client, agent_id: str, tool_scopes: Dict[str, str],
                 contract_id: str | None = None):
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
        # Only pass contract_id when set, so duck-typed clients with
        # the older get_token(agent, scope) signature keep working.
        if self.contract_id:
            token = self.client.get_token(self.agent_id, scope,
                                          contract_id=self.contract_id)
        else:
            token = self.client.get_token(self.agent_id, scope)
        verified = self.client.verify_token(token)
        if verified.get("agent_id") != self.agent_id or verified.get("granted_scope") != scope:
            raise PermissionError("Scopr MCP Guard: token agent/scope mismatch")
        return verified

    def wrap(self, tool_name: str, handler: Callable[..., Any]) -> Callable[..., Any]:
        def guarded(*args, **kwargs):
            self.authorize(tool_name)
            return handler(*args, **kwargs)
        guarded.__name__ = getattr(handler, "__name__", tool_name)
        return guarded

    def wrap_tools(self, handlers: Dict[str, Callable[..., Any]]) -> Dict[str, Callable[..., Any]]:
        return {name: self.wrap(name, fn) for name, fn in handlers.items()}
