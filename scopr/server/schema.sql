-- Scopr database schema (v0.2.1)
-- This mirrors init_db() in scopr/server/main.py, which creates these
-- tables automatically on startup. This file is kept for reference and
-- for manual database setup.

PRAGMA foreign_keys = ON;

-- The autonomous software acting on an owner's behalf.
-- token_version is incremented on revocation so tokens minted before
-- revocation stay invalid even if the agent is later reactivated.
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
    token_version INTEGER NOT NULL DEFAULT 1
);

-- The specific, restricted actions an agent is allowed to take.
CREATE TABLE IF NOT EXISTS agent_scopes (
    agent_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    PRIMARY KEY (agent_id, scope),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);
