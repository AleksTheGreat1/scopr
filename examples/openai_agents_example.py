# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

"""OpenAI Agents SDK: guard function tools with Scopr scopes."""
import os
from scopr.sdk.scopr_sdk import ScoprClient
client = ScoprClient(agent_secret=os.environ["AGENT_SECRET"])

@client.protect("crm_agent", "crm:read")
def read_customer(customer_id: int) -> dict:
    """Read a customer record (requires crm:read)."""
    return {"id": customer_id}
# Register read_customer with your agent as a function tool.
