CREATE TABLE knowledge_memory (
    id TEXT PRIMARY KEY NOT NULL,
    scope TEXT NOT NULL CHECK (json_type(scope) = 'object'),
    body TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) <= 8192),
    confidence TEXT NOT NULL CHECK (confidence IN ('observation', 'hypothesis', 'verification')),
    evidence TEXT NOT NULL CHECK (json_type(evidence) = 'array'),
    lifetime TEXT NOT NULL CHECK (json_type(lifetime, '$.kind') IS 'text'),
    author TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER CHECK (expires_at > created_at),
    disposition TEXT NOT NULL CHECK (disposition IN ('published', 'suggested', 'rejected')),
    reviewer TEXT CHECK (reviewer <> author),
    review_event TEXT UNIQUE,
    reviewed_at INTEGER CHECK (reviewed_at >= created_at),
    CHECK (lifetime ->> '$.kind' IS NOT 'permanent' OR expires_at IS NULL),
    CHECK (lifetime ->> '$.kind' IS NOT 'ttl' OR expires_at IS NOT NULL),
    CHECK ((reviewer IS NULL) = (review_event IS NULL)
        AND (reviewer IS NULL) = (reviewed_at IS NULL)),
    CHECK (disposition <> 'suggested' OR reviewer IS NULL),
    CHECK (disposition <> 'rejected' OR reviewer IS NOT NULL)
) STRICT, WITHOUT ROWID;

CREATE INDEX knowledge_memory_expiry ON knowledge_memory (expires_at, id)
WHERE expires_at IS NOT NULL;
