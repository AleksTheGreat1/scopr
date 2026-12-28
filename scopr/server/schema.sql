-- Scopr database schema (v0.3.2)
-- This mirrors init_db() in scopr/server/main.py, which creates these
-- tables automatically on startup and migrates older databases in place.
-- This file is kept for reference and for manual database setup.

PRAGMA foreign_keys = ON;

-- The autonomous software acting on an owner's behalf.
-- token_version is incremented on revocation (and secret rotation) so
-- tokens minted beforehand stay invalid even if the agent is reactivated.
-- client_secret_hash stores only the SHA-256 hash of the agent's secret;
-- the secret itself is shown once at provisioning and never stored.
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
    token_version INTEGER NOT NULL DEFAULT 1,
    client_secret_hash TEXT,
    pop_public_key TEXT
);

-- The specific, restricted actions an agent is allowed to take.
CREATE TABLE IF NOT EXISTS agent_scopes (
    agent_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    PRIMARY KEY (agent_id, scope),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
);

-- Structured audit trail: one row per security decision, denials included.
-- The same event is emitted to stdout as a JSON line for SIEM ingestion.
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT 'success',
    scope TEXT,
    description TEXT NOT NULL,
    details TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);
