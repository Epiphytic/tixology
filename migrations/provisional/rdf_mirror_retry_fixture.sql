CREATE TABLE IF NOT EXISTS rdf_mirror_retry (
    scope TEXT PRIMARY KEY REFERENCES rdf_mirror_bindings(scope) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    retry_at INTEGER,
    last_error TEXT
) STRICT, WITHOUT ROWID;
