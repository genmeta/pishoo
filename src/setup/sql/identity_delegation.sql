CREATE TABLE IF NOT EXISTS identity_delegation (
    version TEXT PRIMARY KEY,
    owner_name TEXT NOT NULL,
    owner_subject TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    agent_subject TEXT NOT NULL,
    appointed_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS active_identity_agent
ON identity_delegation(owner_name,owner_subject,agent_name) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS signed_http_operation (
    direction TEXT NOT NULL CHECK(direction IN ('in','out')),
    signer_subject TEXT NOT NULL,
    request_id TEXT NOT NULL,
    evidence TEXT NOT NULL CHECK(json_valid(evidence)),
    http_status INTEGER,
    parent_request_id TEXT,
    PRIMARY KEY(direction,signer_subject,request_id)
);
