CREATE TABLE workspace_uploads (
    id TEXT PRIMARY KEY,
    generation TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    origin TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'published', 'retired')),
    cleanup_at INTEGER,
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL,
    media_type TEXT NOT NULL,
    provenance TEXT NOT NULL,
    retention_policy TEXT NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    cleanup_attempts INTEGER NOT NULL DEFAULT 0 CHECK (cleanup_attempts >= 0)
) STRICT;
CREATE INDEX workspace_upload_cleanup ON workspace_uploads (state, cleanup_at, expires_at);

CREATE TABLE workspace_upload_chunks (
    generation TEXT NOT NULL REFERENCES workspace_uploads(generation),
    position INTEGER NOT NULL CHECK (position >= 0),
    size INTEGER NOT NULL CHECK (size > 0),
    sha256 TEXT NOT NULL,
    object_key TEXT NOT NULL,
    stored INTEGER NOT NULL CHECK (stored IN (0, 1)),
    PRIMARY KEY (generation, position)
) STRICT, WITHOUT ROWID;
