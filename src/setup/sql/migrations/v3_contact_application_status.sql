ALTER TABLE contact RENAME TO previous_contact;

CREATE TABLE contact (
    name TEXT PRIMARY KEY NOT NULL CHECK (length(name) > 0),
    subject_id TEXT NOT NULL CHECK (length(subject_id) = 64 AND subject_id NOT GLOB '*[^0-9a-f]*'),
    alias TEXT,
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 80),
    status TEXT NOT NULL CHECK (status IN ('applicant', 'recipient', 'active', 'rejected', 'expired')),
    requests_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(requests_json)),
    offers_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(offers_json)),
    expired_after INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    application_id TEXT CHECK (length(application_id) = 64 AND application_id NOT GLOB '*[^0-9a-f]*')
);

INSERT INTO contact (name, subject_id, alias, description, status, requests_json, offers_json,
                     expired_after, created_at, updated_at)
SELECT name, subject_id, alias, description, CASE status WHEN 'pending' THEN 'applicant' ELSE status END,
       requests_json, offers_json, expired_after, created_at, updated_at
FROM previous_contact;

DROP TABLE previous_contact;
PRAGMA user_version = 3;
