CREATE TABLE IF NOT EXISTS file (
    id TEXT PRIMARY KEY NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT,
    name TEXT NOT NULL DEFAULT '',
    media_type TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    offset INTEGER NOT NULL CHECK (offset >= 0 AND offset <= size),
    sha256 TEXT,
    state TEXT NOT NULL CHECK (state IN ('uploading', 'ready')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    CHECK ((state = 'ready' AND sha256 IS NOT NULL AND length(sha256) = 64
              AND sha256 NOT GLOB '*[^0-9a-f]*' AND offset = size AND expires_at IS NULL)
           OR (state = 'uploading' AND sha256 IS NULL AND expires_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS file_scope ON file(scope);
CREATE UNIQUE INDEX IF NOT EXISTS file_idempotency ON file(scope, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND state = 'uploading';
CREATE INDEX IF NOT EXISTS file_idempotency_lookup ON file(scope, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS file_ready_lookup ON file(scope, sha256)
    WHERE state = 'ready' AND sha256 IS NOT NULL;

PRAGMA user_version = 1;
