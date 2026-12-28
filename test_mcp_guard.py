# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

import pytest
from scopr.integrations.mcp_guard import McpGuard

class FakeClient:
    def __init__(self, allowed): self.allowed = allowed
    def get_token(self, agent_id, scope):
        if scope not in self.allowed: raise PermissionError("denied")
        return "tok"
    def verify_token(self, token): return {"agent_id": "crm_agent", "granted_scope": "crm:read"}

def test_allowed_tool_runs():
    guard = McpGuard(FakeClient({"crm:read"}), "crm_agent", {"read_customer": "crm:read"})
    assert guard.wrap("read_customer", lambda: "ok")() == "ok"

def test_denied_tool_never_runs():
    guard = McpGuard(FakeClient({"crm:read"}), "crm_agent", {"delete_customer": "crm:delete"})
    ran = []
    with pytest.raises(PermissionError):
        guard.wrap("delete_customer", lambda: ran.append(1))()
    assert ran == []

def test_unmapped_tool_fails_closed():
    guard = McpGuard(FakeClient({"crm:read"}), "crm_agent", {})
    with pytest.raises(PermissionError):
        guard.authorize("anything")
