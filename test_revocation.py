# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import os

import requests
from scopr.sdk.scopr_sdk import ScoprClient

# Initialize Scopr client (agent secret from env; admin key only for revocation)
BASE_URL = "http://127.0.0.1:8000"
ADMIN_HEADERS = {"X-Admin-Key": os.getenv("SCOPR_ADMIN_KEY", "")}
scopr = ScoprClient(BASE_URL, agent_secret=os.getenv("SCOPR_AGENT_SECRET"))
AGENT_ID = "agent_123"
SCOPE = "github:repo:write"

# Define a protected tool
@scopr.protect(agent_id=AGENT_ID, scope=SCOPE)
def sensitive_deployment_tool(service_name: str):
    print(f"🚀 [DESTRUCTION/DEPLOY] Deploying {service_name} to production...")
    return {"status": "deployed", "service": service_name}

if __name__ == "__main__":
    print("--- PHASE 1: Normal Operation ---")
    try:
        res = sensitive_deployment_tool("auth-service-v2")
        print(f"Result: {res}\n")
    except Exception as e:
        print(f"Blocked: {e}\n")

    print("--- PHASE 2: Triggering Emergency Kill-Switch ---")
    print(f"🚨 Revoking agent [{AGENT_ID}] on the server...")
    
    # Hit the server's revocation endpoint directly
    revoke_res = requests.post(f"{BASE_URL}/agents/{AGENT_ID}/revoke", headers=ADMIN_HEADERS)
    print(f"Server Response: {revoke_res.json()}\n")

    print("--- PHASE 3: Post-Revocation Attempt ---")
    print("🤖 Agent attempting to run protected tool post-revocation...")
    
    try:
        res = sensitive_deployment_tool("unauthorized-rogue-payload")
        print(f"Result: {res}")
    except Exception as e:
        print(f"❌ SUCCESS! Action correctly blocked by kill-switch: {e}")
