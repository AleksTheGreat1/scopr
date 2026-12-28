# Quickstart (60 seconds)

```bash
export SCOPR_ADMIN_KEY=change-me-admin
export SCOPR_JWT_SECRET=change-me-jwt
docker compose up --build
curl http://127.0.0.1:8000/health
```

Then run an example from `examples/` (MCP, LangChain, OpenAI Agents,
Claude tool use). Point CyberGuard at Scopr's audit log and enable
`auto_revoke_enabled` for the closed loop: rogue agents get revoked
automatically. Commercial use requires a licence — see LICENSE.
