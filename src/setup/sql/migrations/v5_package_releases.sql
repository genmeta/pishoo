ALTER TABLE package RENAME TO old_package;
ALTER TABLE package_dependency RENAME TO old_dependency;

CREATE TABLE package (
  name TEXT PRIMARY KEY NOT NULL,
  author TEXT,
  author_subject TEXT,
  is_root INTEGER NOT NULL DEFAULT 0 CHECK(is_root IN (0,1)),
  installed_at INTEGER NOT NULL,
  default_version TEXT NOT NULL,
  FOREIGN KEY(name,default_version) REFERENCES package_release(name,version)
    DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE package_release (
  name TEXT NOT NULL REFERENCES package(name) ON DELETE CASCADE,
  version TEXT NOT NULL,
  has_lib INTEGER NOT NULL CHECK(has_lib IN (0,1)),
  has_app INTEGER NOT NULL CHECK(has_app IN (0,1)),
  meta_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(meta_json)),
  package_sha256 TEXT,
  signer_fp TEXT,
  installed_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(name,version),
  CHECK(has_lib OR has_app)
);
CREATE TABLE package_dependency (
  package_name TEXT NOT NULL,
  package_version TEXT NOT NULL,
  dependency_name TEXT NOT NULL REFERENCES package(name) ON DELETE RESTRICT,
  version TEXT NOT NULL,
  expected_author TEXT,
  PRIMARY KEY(package_name,package_version,dependency_name),
  FOREIGN KEY(package_name,package_version)
    REFERENCES package_release(name,version) ON DELETE CASCADE,
  CHECK(package_name<>dependency_name)
);
CREATE INDEX dependency_by_provider ON package_dependency(dependency_name);

INSERT INTO package(name,author,author_subject,is_root,installed_at,default_version)
  SELECT name,author,author_subject,is_root,installed_at,version FROM old_package;
INSERT INTO package_release(name,version,has_lib,has_app,meta_json,
                            package_sha256,signer_fp,installed_at,updated_at)
  SELECT name,version,has_lib,has_app,meta_json,
         package_sha256,signer_fp,installed_at,updated_at FROM old_package;
INSERT INTO package_dependency(package_name,package_version,dependency_name,version,expected_author)
  SELECT d.package_name,p.version,d.dependency_name,d.version,d.expected_author
  FROM old_dependency d LEFT JOIN old_package p ON p.name=d.package_name;
