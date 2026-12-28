# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import os
from scopr.sdk.scopr_sdk import ScoprClient

# Initialize the Scopr client pointing to your local server.
# The agent's own secret is read from the environment. It is issued once
# when the agent is provisioned (see README quickstart) — the SDK never
# holds the global admin key.
scopr = ScoprClient(agent_secret=os.getenv("SCOPR_AGENT_SECRET"))

AGENT_ID = "agent_123"
REQUIRED_SCOPE = "github:repo:write"

print("🛡️ Initializing Scopr SDK wrapper for autonomous agent...")

try:
    # 1. Execute a protected tool call cleanly through the SDK
    print(f"🔄 Requesting scoped authorization for scope: [{REQUIRED_SCOPE}]...")
    result = scopr.execute_action(
        agent_id=AGENT_ID,
        scope=REQUIRED_SCOPE,
        endpoint="/resource/github/commit"
    )
    
    print("\n🎉 SDK Action Execution Successful!")
    print(result)

except Exception as e:
    print(f"\n❌ Scopr Authorization Error: {e}")
