-- Schema of the published Access baseline before consolidation.
CREATE TABLE "access_reviews" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL CHECK (length(request_id) > 0),
    visitor TEXT NOT NULL CHECK (length(visitor) > 0),
    visitor_sid BLOB NOT NULL CHECK (length(visitor_sid) BETWEEN 1 AND 64),
    method TEXT NOT NULL CHECK (length(method) > 0 AND method = upper(method)),
    api TEXT NOT NULL CHECK (substr(api, 1, 1) = '/'),
    stage INTEGER NOT NULL CHECK (stage IN (0, 1, 2, 3)),
    reason TEXT NOT NULL CHECK (length(reason) > 0),
    expired_after INTEGER NOT NULL CHECK (typeof(expired_after) = 'integer'),
    updated_at INTEGER NOT NULL CHECK (typeof(updated_at) = 'integer'),
    created_at INTEGER NOT NULL CHECK (typeof(created_at) = 'integer'),
    remember INTEGER CHECK (remember IN (0, 1)),
    decided_at INTEGER,
    grant_expires_at INTEGER,
    consumed_at INTEGER,
    invalidated_at INTEGER,
    CHECK (expired_after > created_at)
);
CREATE TABLE access_rules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    method       TEXT NOT NULL CHECK (length(method) > 0 AND method = upper(method)),
    api          TEXT NOT NULL CHECK (
        substr(api, 1, 1) = '/' AND (api = '/' OR substr(api, -1, 1) != '/')
    ),
    effect       TEXT NOT NULL CHECK (effect IN ('allow', 'review', 'deny')),
    grantee_type INTEGER NOT NULL CHECK (grantee_type IN (0, 1, 2, 3, 4)),
    grantee      TEXT NOT NULL CHECK (length(grantee) > 0),
    updated_at    INTEGER NOT NULL CHECK (typeof(updated_at) = 'integer'),
    created_at    INTEGER NOT NULL CHECK (typeof(created_at) = 'integer'),
    UNIQUE (grantee, method, api)
);
CREATE TABLE contact_applications (
    application_id TEXT PRIMARY KEY CHECK (length(application_id) = 64),
    applicant_name TEXT NOT NULL CHECK (length(applicant_name) > 0),
    applicant_sid BLOB NOT NULL CHECK (length(applicant_sid) BETWEEN 1 AND 64),
    payload_hash TEXT NOT NULL CHECK (length(payload_hash) = 64),
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'expired', 'denied', 'revoked')),
    received_at INTEGER NOT NULL CHECK (typeof(received_at) = 'integer'),
    expired_after INTEGER NOT NULL CHECK (typeof(expired_after) = 'integer'),
    CHECK (expired_after > received_at)
);
CREATE TABLE contact_deletions (
    name TEXT PRIMARY KEY,
    updated_at INTEGER NOT NULL
);
CREATE TABLE "contacts" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    subject_id BLOB NOT NULL CHECK (length(subject_id) BETWEEN 1 AND 64),
    alias TEXT,
    class TEXT NOT NULL DEFAULT '',
    grants TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(grants) AND json_type(grants) = 'object'),
    offers TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(offers) AND json_type(offers) = 'object'),
    requests TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(requests) AND json_type(requests) = 'object'),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 80),
    status INTEGER NOT NULL CHECK (status IN (0, 2, 3, 4, 5)),
    expired_after INTEGER NOT NULL CHECK (typeof(expired_after) = 'integer'),
    updated_at INTEGER NOT NULL CHECK (typeof(updated_at) = 'integer'),
    created_at INTEGER NOT NULL CHECK (typeof(created_at) = 'integer'),
    CHECK (created_at <= updated_at)
);
CREATE TABLE module (
    module_name  TEXT PRIMARY KEY CHECK (length(module_name) > 0),
    version      INTEGER NOT NULL CHECK (version >= 0),
    descriptions TEXT NOT NULL DEFAULT '',
    keywords     TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(keywords) AND json_type(keywords) = 'array'),
    author       TEXT,
    license      TEXT,
    dependencies TEXT NOT NULL DEFAULT '{}'
        CHECK (json_valid(dependencies) AND json_type(dependencies) = 'object')
);
CREATE INDEX access_reviews_once ON access_reviews(visitor,visitor_sid,method,api,grant_expires_at)
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL;
CREATE UNIQUE INDEX access_reviews_pending_scope
    ON access_reviews(visitor,visitor_sid,method,api) WHERE stage=0;
CREATE INDEX access_reviews_stage_expired_after ON access_reviews(stage,expired_after);
CREATE INDEX access_rules_api_method ON access_rules (api, method);
CREATE INDEX access_rules_grantee ON access_rules (grantee);
CREATE INDEX contact_applications_applicant
    ON contact_applications (applicant_name, status, received_at);
CREATE INDEX contacts_status_expired_after ON contacts (status, expired_after);
CREATE INDEX contacts_updated_at ON contacts (updated_at, name);
CREATE TRIGGER access_reviews_contact_delete AFTER DELETE ON contacts BEGIN
    UPDATE access_reviews SET invalidated_at=CAST(strftime('%s','now') AS INTEGER)
    WHERE visitor=OLD.name AND stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL;
END;
CREATE TRIGGER access_reviews_contact_insert AFTER INSERT ON contacts BEGIN
    UPDATE access_reviews SET invalidated_at=CAST(strftime('%s','now') AS INTEGER)
    WHERE visitor=NEW.name AND (visitor_sid != NEW.subject_id OR NEW.status=5)
      AND stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL;
END;
CREATE TRIGGER access_reviews_contact_update AFTER UPDATE OF subject_id,status ON contacts
WHEN NEW.subject_id != OLD.subject_id OR NEW.status != OLD.status BEGIN
    UPDATE access_reviews SET invalidated_at=CAST(strftime('%s','now') AS INTEGER)
    WHERE visitor=OLD.name AND stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL;
END;
CREATE TRIGGER access_reviews_policy_delete AFTER DELETE ON access_rules BEGIN
    UPDATE access_reviews SET invalidated_at=CAST(strftime('%s','now') AS INTEGER)
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL AND ((method=OLD.method OR OLD.method='*') AND (api=OLD.api OR OLD.api='/' OR substr(api,1,length(OLD.api)+1)=OLD.api||'/'));
END;
CREATE TRIGGER access_reviews_policy_insert AFTER INSERT ON access_rules BEGIN
    UPDATE access_reviews SET invalidated_at=CAST(strftime('%s','now') AS INTEGER)
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL AND ((method=NEW.method OR NEW.method='*') AND (api=NEW.api OR NEW.api='/' OR substr(api,1,length(NEW.api)+1)=NEW.api||'/'));
END;
CREATE TRIGGER access_reviews_policy_update AFTER UPDATE ON access_rules BEGIN
    UPDATE access_reviews SET invalidated_at=CAST(strftime('%s','now') AS INTEGER)
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL AND (((method=OLD.method OR OLD.method='*') AND (api=OLD.api OR OLD.api='/' OR substr(api,1,length(OLD.api)+1)=OLD.api||'/')) OR ((method=NEW.method OR NEW.method='*') AND (api=NEW.api OR NEW.api='/' OR substr(api,1,length(NEW.api)+1)=NEW.api||'/')));
END;
CREATE TRIGGER access_rules_anyone_exclusive_insert
BEFORE INSERT ON access_rules
WHEN (NEW.grantee = '*?' AND EXISTS (
        SELECT 1 FROM access_rules
        WHERE method = NEW.method AND api = NEW.api AND grantee IN ('**', '?')
    ))
 OR (NEW.grantee IN ('**', '?') AND EXISTS (
        SELECT 1 FROM access_rules
        WHERE method = NEW.method AND api = NEW.api AND grantee = '*?'
    ))
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;
CREATE TRIGGER access_rules_anyone_exclusive_update
BEFORE UPDATE OF grantee, method, api ON access_rules
WHEN (NEW.grantee = '*?' AND EXISTS (
        SELECT 1 FROM access_rules
        WHERE id != NEW.id AND method = NEW.method AND api = NEW.api
          AND grantee IN ('**', '?')
    ))
 OR (NEW.grantee IN ('**', '?') AND EXISTS (
        SELECT 1 FROM access_rules
        WHERE id != NEW.id AND method = NEW.method AND api = NEW.api
          AND grantee = '*?'
    ))
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;
CREATE TRIGGER contacts_delete_exact_rules AFTER DELETE ON contacts
BEGIN
    DELETE FROM access_rules WHERE grantee = OLD.name;
    INSERT INTO contact_deletions(name, updated_at) VALUES(OLD.name, CAST(strftime('%s', 'now') AS INTEGER))
    ON CONFLICT(name) DO UPDATE SET updated_at = excluded.updated_at;
END;
CREATE TRIGGER contacts_inserted AFTER INSERT ON contacts
BEGIN
    DELETE FROM contact_deletions WHERE name = NEW.name;
END;
CREATE TRIGGER contacts_updated AFTER UPDATE ON contacts
WHEN NEW.updated_at = OLD.updated_at
BEGIN
    UPDATE contacts SET updated_at = max(OLD.updated_at, CAST(strftime('%s', 'now') AS INTEGER)) WHERE id = NEW.id;
END;
CREATE TRIGGER module_single_row
BEFORE INSERT ON module
WHEN EXISTS (SELECT 1 FROM module)
BEGIN
    SELECT RAISE(ABORT, 'module table can contain only one row');
END;
INSERT INTO module(module_name,version) VALUES('access',3);
