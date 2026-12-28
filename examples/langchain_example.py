# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.

"""LangChain: wrap a tool so Scopr authorizes it before execution."""
import os
from scopr.sdk.scopr_sdk import ScoprClient
client = ScoprClient(agent_secret=os.environ["AGENT_SECRET"])

@client.protect("crm_agent", "crm:read")
def read_customer(customer_id: int) -> dict:
    return {"id": customer_id}
# Use read_customer as your LangChain tool function. A prompt-injected
# delete attempt has no granted scope, so it is denied before running.
