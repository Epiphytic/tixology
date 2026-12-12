CREATE TABLE schema_managers (
    principal TEXT NOT NULL,
    scope TEXT NOT NULL,
    issuer_root TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (principal, scope)
) WITHOUT ROWID;

CREATE TABLE schema_versions (
    scope TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    digest TEXT NOT NULL,
    turtle TEXT NOT NULL,
    publisher TEXT NOT NULL,
    published_at INTEGER NOT NULL,
    PRIMARY KEY (scope, name, version)
) WITHOUT ROWID;

CREATE TRIGGER schema_versions_no_update BEFORE UPDATE ON schema_versions
BEGIN
    SELECT RAISE(ABORT, 'immutable schema version');
END;
CREATE TRIGGER schema_versions_no_delete BEFORE DELETE ON schema_versions
BEGIN
    SELECT RAISE(ABORT, 'immutable schema version');
END;
