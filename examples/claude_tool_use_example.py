# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

"""Claude tool use: check Scopr before dispatching a tool_use block."""
import os
from scopr.sdk.scopr_sdk import ScoprClient
from scopr.integrations.mcp_guard import McpGuard
client = ScoprClient(agent_secret=os.environ["AGENT_SECRET"])
guard = McpGuard(client, "crm_agent", {"read_customer": "crm:read"})
def dispatch(tool_name, tool_input):
    guard.authorize(tool_name)          # raises PermissionError if denied
    return {"result": f"{tool_name} executed with {tool_input}"}
