# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

"""MCP: authorize each tool call with a Scopr scope before it runs."""
import os
from scopr.sdk.scopr_sdk import ScoprClient
from scopr.integrations.mcp_guard import McpGuard

client = ScoprClient(agent_secret=os.environ["AGENT_SECRET"])
guard = McpGuard(client, "crm_agent", {
    "read_customer": "crm:read",
    "delete_customer": "crm:delete",   # agent was never granted this
})
tools = guard.wrap_tools({
    "read_customer": lambda cid: {"id": cid},
    "delete_customer": lambda cid: {"deleted": cid},
})
print(tools["read_customer"](42))       # allowed
print(tools["delete_customer"](42))     # PermissionError: blocked before the tool runs
