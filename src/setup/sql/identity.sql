CREATE TABLE IF NOT EXISTS setting (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proxy_location (
    location TEXT PRIMARY KEY NOT NULL,
    proxy_pass TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identity_delegation (
    version TEXT PRIMARY KEY NOT NULL,
    owner_name TEXT NOT NULL,
    owner_subject TEXT NOT NULL CHECK (length(owner_subject) = 64 AND owner_subject NOT GLOB '*[^0-9a-f]*'),
    agent_name TEXT NOT NULL,
    agent_subject TEXT NOT NULL CHECK (length(agent_subject) = 64 AND agent_subject NOT GLOB '*[^0-9a-f]*'),
    appointed_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS active_identity_agent
ON identity_delegation(owner_name,owner_subject,agent_name) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS signed_http_operation (
    direction TEXT NOT NULL CHECK(direction IN ('in','out')),
    signer_subject TEXT NOT NULL CHECK (length(signer_subject) = 64 AND signer_subject NOT GLOB '*[^0-9a-f]*'),
    request_id TEXT NOT NULL,
    evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
    http_status INTEGER,
    parent_request_id TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(direction,signer_subject,request_id)
);

CREATE INDEX IF NOT EXISTS idx_signed_http_operation_created ON signed_http_operation(created_at);

CREATE TABLE IF NOT EXISTS contact (
    name TEXT PRIMARY KEY NOT NULL CHECK (length(name) > 0),
    subject_id TEXT NOT NULL CHECK (length(subject_id) = 64 AND subject_id NOT GLOB '*[^0-9a-f]*'),
    alias TEXT,
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 80),
    status TEXT NOT NULL CHECK (status IN ('applicant', 'recipient', 'active', 'rejected', 'expired')),
    requests_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(requests_json)),
    offers_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(offers_json)),
    expired_after INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS code_signing_crl (
    issuer_id TEXT PRIMARY KEY NOT NULL CHECK (length(issuer_id) = 64 AND issuer_id NOT GLOB '*[^0-9a-f]*'),
    crl_der BLOB NOT NULL CHECK (length(crl_der) > 0 AND length(crl_der) <= 4194304),
    updated_at INTEGER NOT NULL
);
