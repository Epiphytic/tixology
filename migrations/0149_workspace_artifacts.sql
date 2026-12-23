-- One catalog per project. Only the archive adapter stores payload bytes.
CREATE TABLE workspace_artifacts (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    origin TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    provenance TEXT NOT NULL,
    url TEXT,
    media_type TEXT,
    size INTEGER,
    sha256 TEXT,
    retention_policy TEXT,
    object_key TEXT,
    key_version INTEGER,
    CHECK (
        (url IS NOT NULL AND media_type IS NULL AND size IS NULL AND sha256 IS NULL
         AND retention_policy IS NULL AND object_key IS NULL AND key_version IS NULL)
        OR
        (url IS NULL AND media_type IS NOT NULL AND size IS NOT NULL AND sha256 IS NOT NULL
         AND retention_policy IS NOT NULL AND object_key IS NOT NULL AND key_version IS NOT NULL)
    )
) STRICT;
