CREATE TABLE dashboard_invitations (
    id TEXT PRIMARY KEY,
    secret_digest TEXT,
    issuer TEXT NOT NULL,
    parent_id TEXT NOT NULL REFERENCES grants(id),
    scope TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at = issued_at + 600),
    grant_seconds INTEGER NOT NULL CHECK (grant_seconds BETWEEN 1 AND 604800),
    browser_key TEXT,
    paired_at INTEGER CHECK (paired_at >= issued_at AND paired_at < expires_at),
    approved_at INTEGER CHECK (approved_at >= paired_at AND approved_at < expires_at),
    grant_id TEXT UNIQUE REFERENCES grants(id),
    cancelled_at INTEGER CHECK (cancelled_at >= issued_at AND cancelled_at < expires_at),
    retire_at INTEGER GENERATED ALWAYS AS (coalesce(approved_at + 600, expires_at)) VIRTUAL,
    CHECK ((browser_key IS NULL) = (paired_at IS NULL)),
    CHECK ((approved_at IS NULL) = (grant_id IS NULL)),
    CHECK (approved_at IS NULL OR (paired_at IS NOT NULL AND cancelled_at IS NULL)),
    CHECK ((secret_digest IS NULL) = (approved_at IS NOT NULL OR cancelled_at IS NOT NULL))
) STRICT;

CREATE INDEX dashboard_invitations_retention
    ON dashboard_invitations(retire_at, id);
