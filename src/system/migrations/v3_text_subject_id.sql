ALTER TABLE administrator RENAME TO administrator_v2;
ALTER TABLE managed_user RENAME TO managed_user_v2;

CREATE TABLE administrator (
    name TEXT PRIMARY KEY NOT NULL,
    subject_id TEXT NOT NULL CHECK (length(subject_id) = 64 AND subject_id NOT GLOB '*[^0-9a-f]*')
);

CREATE TABLE managed_user (
    name TEXT PRIMARY KEY NOT NULL,
    subject_id TEXT NOT NULL CHECK (length(subject_id) = 64 AND subject_id NOT GLOB '*[^0-9a-f]*'),
    profile_path TEXT NOT NULL UNIQUE,
    phase TEXT NOT NULL CHECK (phase IN ('pending', 'active', 'deleting', 'removed'))
);

INSERT INTO administrator(name,subject_id)
SELECT name,CASE WHEN typeof(subject_id)='blob' AND length(subject_id)=32 THEN lower(hex(subject_id))
                 ELSE lower(CAST(subject_id AS TEXT)) END
FROM administrator_v2;

INSERT INTO managed_user(name,subject_id,profile_path,phase)
SELECT name,CASE WHEN typeof(subject_id)='blob' AND length(subject_id)=32 THEN lower(hex(subject_id))
                 ELSE lower(CAST(subject_id AS TEXT)) END,profile_path,phase
FROM managed_user_v2;

DROP TABLE administrator_v2;
DROP TABLE managed_user_v2;
PRAGMA user_version = 3;
