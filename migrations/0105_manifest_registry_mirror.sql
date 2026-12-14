CREATE TABLE registry_mirror_rules (
    direction TEXT NOT NULL CHECK (direction IN ('import', 'export')),
    peer_origin TEXT NOT NULL,
    original_origin TEXT NOT NULL,
    namespace TEXT NOT NULL,
    publisher TEXT NOT NULL,
    kind TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (direction, peer_origin, original_origin, namespace, publisher, kind, grant_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE registry_mirrored_manifests (
    origin TEXT NOT NULL,
    publisher TEXT NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest_digest TEXT NOT NULL UNIQUE,
    receipt TEXT NOT NULL,
    manifest TEXT NOT NULL,
    envelope TEXT NOT NULL,
    payloads TEXT NOT NULL,
    route TEXT NOT NULL,
    PRIMARY KEY (origin, publisher, namespace, name, version)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER registry_mirrors_no_update BEFORE UPDATE ON registry_mirrored_manifests
BEGIN SELECT RAISE(ABORT, 'immutable registry mirror'); END;
CREATE TRIGGER registry_mirrors_no_delete BEFORE DELETE ON registry_mirrored_manifests
BEGIN SELECT RAISE(ABORT, 'immutable registry mirror'); END;
CREATE TRIGGER registry_mirrors_no_replace BEFORE INSERT ON registry_mirrored_manifests
WHEN EXISTS (SELECT 1 FROM registry_mirrored_manifests WHERE manifest_digest = NEW.manifest_digest)
 OR EXISTS (SELECT 1 FROM registry_mirrored_manifests WHERE origin = NEW.origin AND publisher = NEW.publisher
            AND namespace = NEW.namespace AND name = NEW.name AND version = NEW.version)
BEGIN SELECT RAISE(ABORT, 'immutable registry mirror'); END;
