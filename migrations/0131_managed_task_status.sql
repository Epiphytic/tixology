-- Host IDs and refresh nonces remain reserved after expiry or revocation.
CREATE TABLE managed_status_hosts (
    host TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    reporter TEXT NOT NULL,
    reader TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    observed_at INTEGER,
    received_at INTEGER,
    snapshot TEXT,
    CHECK ((snapshot IS NULL AND received_at IS NULL AND observed_at IS NULL)
        OR (snapshot IS NOT NULL AND received_at IS NOT NULL AND observed_at IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE INDEX managed_status_reader ON managed_status_hosts(task_id,reader,host)
    WHERE revoked_at IS NULL;

CREATE TABLE managed_status_refreshes (
    serial INTEGER PRIMARY KEY,
    nonce TEXT NOT NULL UNIQUE,
    host TEXT NOT NULL REFERENCES managed_status_hosts(host),
    requested_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    answered_at INTEGER,
    snapshot TEXT,
    CHECK (snapshot IS NULL OR answered_at IS NOT NULL)
) STRICT;

CREATE INDEX managed_status_refresh_queue ON managed_status_refreshes(host,expires_at,nonce);

-- Answer bodies are held only for the fresh window. Compact rows preserve
-- consumed nonce fences without permanently retaining copies of snapshots.
CREATE INDEX managed_status_answer_cleanup ON managed_status_refreshes(expires_at)
    WHERE snapshot IS NOT NULL;

CREATE INDEX managed_status_answer_host ON managed_status_refreshes(host)
    WHERE snapshot IS NOT NULL;
