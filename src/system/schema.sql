CREATE TABLE administrator (
    name TEXT PRIMARY KEY NOT NULL,
    subject_id TEXT NOT NULL CHECK (length(subject_id) = 64 AND subject_id NOT GLOB '*[^0-9a-f]*')
);

CREATE TABLE device (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    first_administrator TEXT NOT NULL
);

-- Historic phases remain valid for recovery of existing device catalogs.
CREATE TABLE managed_user (
    name TEXT PRIMARY KEY NOT NULL,
    subject_id TEXT NOT NULL CHECK (length(subject_id) = 64 AND subject_id NOT GLOB '*[^0-9a-f]*'),
    profile_path TEXT NOT NULL UNIQUE,
    phase TEXT NOT NULL CHECK (phase IN ('pending', 'active', 'deleting', 'removed'))
);

PRAGMA user_version = 3;
