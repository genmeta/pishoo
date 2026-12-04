CREATE TABLE IF NOT EXISTS acl.communication_contract (
    package TEXT PRIMARY KEY,
    version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acl.communication_grant (
    source_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    method TEXT NOT NULL,
    pattern TEXT NOT NULL,
    grantee TEXT NOT NULL,
    subject BLOB,
    effect TEXT NOT NULL CHECK(effect IN ('allow','deny','review')),
    priority INTEGER NOT NULL,
    PRIMARY KEY(source_id,operation,method,pattern)
);
CREATE INDEX IF NOT EXISTS acl.communication_grant_operation ON communication_grant(method,operation);
CREATE TRIGGER IF NOT EXISTS acl.communication_grant_revoke
AFTER DELETE ON access_rules BEGIN
    DELETE FROM communication_grant WHERE source_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS acl.communication_grant_edit
AFTER UPDATE OF effect ON access_rules BEGIN
    UPDATE communication_grant SET effect=NEW.effect WHERE source_id=NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS acl.communication_grant_contact_delete
AFTER DELETE ON contacts BEGIN
    DELETE FROM communication_grant WHERE grantee=OLD.name AND subject=OLD.subject_id;
END;
CREATE TRIGGER IF NOT EXISTS acl.communication_grant_contact_transfer
AFTER UPDATE OF subject_id ON contacts WHEN NEW.subject_id<>OLD.subject_id BEGIN
    DELETE FROM communication_grant WHERE grantee=OLD.name AND subject=OLD.subject_id;
END;
