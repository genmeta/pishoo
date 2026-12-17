CREATE TABLE IF NOT EXISTS package (
    name TEXT PRIMARY KEY NOT NULL,
    author TEXT,
    version TEXT NOT NULL,
    has_lib INTEGER NOT NULL CHECK (has_lib IN (0, 1)),
    has_app INTEGER NOT NULL CHECK (has_app IN (0, 1)),
    is_root INTEGER NOT NULL DEFAULT 0 CHECK (is_root IN (0, 1)),
    meta_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
    author_subject TEXT,
    package_sha256 TEXT,
    signer_fp TEXT,
    installed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK (has_lib OR has_app)
);

CREATE TABLE IF NOT EXISTS package_dependency (
    package_name TEXT NOT NULL REFERENCES package(name) ON DELETE CASCADE,
    dependency_name TEXT NOT NULL REFERENCES package(name) ON DELETE RESTRICT,
    version TEXT NOT NULL,
    expected_author TEXT,
    PRIMARY KEY (package_name, dependency_name),
    CHECK (package_name <> dependency_name)
);

PRAGMA user_version = 4;
