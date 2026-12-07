CREATE TABLE IF NOT EXISTS identity_delegation (
    agent_name TEXT PRIMARY KEY,
    owner_subject TEXT NOT NULL,
    agent_subject TEXT NOT NULL,
    version TEXT NOT NULL UNIQUE,
    appointed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signed_http_nonce (
    signer_subject TEXT NOT NULL,
    request_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY(signer_subject, request_id)
);
