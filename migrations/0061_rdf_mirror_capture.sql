CREATE TABLE rdf_mirror_managers (
    scope TEXT NOT NULL,
    principal TEXT NOT NULL,
    issuer_root TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (scope, principal)
) STRICT, WITHOUT ROWID;

CREATE TABLE rdf_mirror_bindings (
    scope TEXT PRIMARY KEY NOT NULL,
    repository TEXT NOT NULL,
    branch TEXT NOT NULL,
    publishing_actor TEXT NOT NULL,
    baseline_sequence INTEGER NOT NULL CHECK (baseline_sequence >= 0),
    last_sequence INTEGER NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    interrupted INTEGER NOT NULL DEFAULT 0 CHECK (interrupted IN (0, 1)),
    UNIQUE (repository, branch)
) STRICT, WITHOUT ROWID;

-- Keep the end of the prior interval after releasing its queued bytes.
CREATE TABLE rdf_mirror_previous_coverage (
    scope TEXT PRIMARY KEY NOT NULL,
    last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE rdf_mirror_events (
    scope TEXT NOT NULL REFERENCES rdf_mirror_bindings(scope) ON DELETE CASCADE,
    sequence INTEGER NOT NULL CHECK (sequence >= 0),
    event_id TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('baseline', 'upsert', 'delete', 'withdraw')),
    PRIMARY KEY (scope, sequence),
    CHECK ((sequence = 0) = (operation = 'baseline'))
) STRICT, WITHOUT ROWID;

CREATE TABLE rdf_mirror_snapshots (
    scope TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    inline_turtle TEXT,
    staged_version INTEGER,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    withdrawn INTEGER NOT NULL DEFAULT 0 CHECK (withdrawn IN (0, 1)),
    PRIMARY KEY (scope, sequence, destination, source),
    FOREIGN KEY (scope, sequence) REFERENCES rdf_mirror_events(scope, sequence) ON DELETE CASCADE,
    FOREIGN KEY (destination, source, staged_version) REFERENCES rdf_publications(destination, source, version),
    CHECK (staged_version IS NULL OR (version = staged_version AND inline_turtle IS NULL)),
    CHECK (withdrawn = 0 OR (bytes = 0 AND staged_version IS NULL AND inline_turtle IS NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_mirror_latest_source
    ON rdf_mirror_snapshots(scope, destination, source, sequence DESC);
CREATE INDEX rdf_mirror_publication_pins ON rdf_mirror_snapshots(destination, source, staged_version)
    WHERE staged_version IS NOT NULL;

CREATE TABLE rdf_mirror_deleted_heads (
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    PRIMARY KEY (destination, source)
) STRICT, WITHOUT ROWID;
