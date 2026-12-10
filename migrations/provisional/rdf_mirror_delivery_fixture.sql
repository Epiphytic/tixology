ALTER TABLE rdf_mirror_events ADD COLUMN accepted_by TEXT;

CREATE TABLE rdf_mirror_delivery (
    scope TEXT PRIMARY KEY REFERENCES rdf_mirror_bindings(scope) ON DELETE CASCADE,
    confirmed_sequence INTEGER NOT NULL DEFAULT -1 CHECK (confirmed_sequence >= -1),
    confirmed_sha TEXT NOT NULL,
    intent_message TEXT,
    suspect_sha TEXT,
    diverged INTEGER NOT NULL DEFAULT 0 CHECK (diverged IN (0, 1))
) STRICT, WITHOUT ROWID;
