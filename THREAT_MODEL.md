# Scopr Threat Model

## Protects against
- Prompt-injected or compromised agents attempting actions outside granted scopes
- Stolen/replayed tokens after revocation (token_version invalidation)
- One agent minting tokens for another (per-agent credentials)
- Silent misuse: every issue/deny/revoke is audit-logged as JSON telemetry

## Does not protect against
- A compromised Scopr server or leaked admin key (protect SCOPR_ADMIN_KEY)
- Malicious actions inside a legitimately granted scope (grant least privilege)
- Host/OS compromise of the machine running Scopr
- Social engineering of the operator who grants scopes

## Assumptions
Operators grant narrow scopes, keep admin/agent secrets in environment
variables, run Scopr on a trusted host, and monitor CyberGuard alerts.
