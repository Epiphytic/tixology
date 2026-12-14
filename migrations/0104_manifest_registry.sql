CREATE TABLE registry_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    origin TEXT NOT NULL UNIQUE
);

CREATE TABLE registry_publishers (
    grant_id TEXT NOT NULL REFERENCES grants(id),
    kind TEXT NOT NULL,
    PRIMARY KEY (grant_id, kind)
) WITHOUT ROWID;

CREATE TABLE registry_manifests (
    manifest_digest TEXT PRIMARY KEY,
    origin TEXT NOT NULL REFERENCES registry_identity(origin),
    publisher TEXT NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    receipt TEXT NOT NULL,
    manifest TEXT NOT NULL,
    envelope TEXT NOT NULL,
    payloads TEXT NOT NULL,
    UNIQUE (namespace, publisher, name, version)
) WITHOUT ROWID;

CREATE TABLE registry_revocations (
    manifest_digest TEXT PRIMARY KEY REFERENCES registry_manifests(manifest_digest),
    receipt TEXT NOT NULL
) WITHOUT ROWID;

CREATE TRIGGER registry_identity_no_update BEFORE UPDATE ON registry_identity
BEGIN SELECT RAISE(ABORT, 'immutable registry identity'); END;
CREATE TRIGGER registry_identity_no_delete BEFORE DELETE ON registry_identity
BEGIN SELECT RAISE(ABORT, 'immutable registry identity'); END;
CREATE TRIGGER registry_identity_no_replace BEFORE INSERT ON registry_identity
WHEN EXISTS (SELECT 1 FROM registry_identity)
BEGIN SELECT RAISE(ABORT, 'immutable registry identity'); END;

CREATE TRIGGER registry_manifests_no_update BEFORE UPDATE ON registry_manifests
BEGIN SELECT RAISE(ABORT, 'immutable registry manifest'); END;
CREATE TRIGGER registry_manifests_no_delete BEFORE DELETE ON registry_manifests
BEGIN SELECT RAISE(ABORT, 'immutable registry manifest'); END;
CREATE TRIGGER registry_manifests_no_replace BEFORE INSERT ON registry_manifests
WHEN EXISTS (SELECT 1 FROM registry_manifests WHERE manifest_digest = NEW.manifest_digest)
 OR EXISTS (SELECT 1 FROM registry_manifests WHERE namespace = NEW.namespace AND publisher = NEW.publisher
            AND name = NEW.name AND version = NEW.version)
BEGIN SELECT RAISE(ABORT, 'immutable registry manifest'); END;

CREATE TRIGGER registry_revocations_no_update BEFORE UPDATE ON registry_revocations
BEGIN SELECT RAISE(ABORT, 'immutable registry revocation'); END;
CREATE TRIGGER registry_revocations_no_delete BEFORE DELETE ON registry_revocations
BEGIN SELECT RAISE(ABORT, 'immutable registry revocation'); END;
CREATE TRIGGER registry_revocations_no_replace BEFORE INSERT ON registry_revocations
WHEN EXISTS (SELECT 1 FROM registry_revocations WHERE manifest_digest = NEW.manifest_digest)
BEGIN SELECT RAISE(ABORT, 'immutable registry revocation'); END;
