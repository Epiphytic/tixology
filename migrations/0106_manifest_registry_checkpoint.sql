CREATE TABLE registry_mirror_checkpoints (
    origin TEXT NOT NULL,
    publisher TEXT NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    kind TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    issued_at INTEGER NOT NULL CHECK (issued_at > 0),
    state TEXT NOT NULL CHECK (state IN ('active', 'withdrawn')),
    checkpoint_digest TEXT NOT NULL UNIQUE,
    envelope TEXT NOT NULL,
    route TEXT NOT NULL,
    receipt TEXT NOT NULL,
    PRIMARY KEY (origin, publisher, namespace, name, version, sequence DESC)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER registry_checkpoints_no_update BEFORE UPDATE ON registry_mirror_checkpoints
BEGIN SELECT RAISE(ABORT, 'immutable registry checkpoint'); END;
CREATE TRIGGER registry_checkpoints_no_delete BEFORE DELETE ON registry_mirror_checkpoints
BEGIN SELECT RAISE(ABORT, 'immutable registry checkpoint'); END;
CREATE TRIGGER registry_checkpoints_no_replace BEFORE INSERT ON registry_mirror_checkpoints
WHEN EXISTS (SELECT 1 FROM registry_mirror_checkpoints WHERE checkpoint_digest = NEW.checkpoint_digest)
 OR EXISTS (SELECT 1 FROM registry_mirror_checkpoints WHERE origin = NEW.origin AND publisher = NEW.publisher
            AND namespace = NEW.namespace AND name = NEW.name AND version = NEW.version
            AND (sequence >= NEW.sequence OR manifest_digest <> NEW.manifest_digest
                 OR kind <> NEW.kind OR state = 'withdrawn' OR issued_at > NEW.issued_at))
BEGIN SELECT RAISE(ABORT, 'immutable registry checkpoint or stale revision'); END;
