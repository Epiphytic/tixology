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
    serial INTEGER NOT NULL CHECK (serial > 0),
    nonce TEXT NOT NULL,
    host TEXT NOT NULL REFERENCES managed_status_hosts(host),
    requested_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    answered_at INTEGER,
    snapshot TEXT,
    PRIMARY KEY (host,serial),
    UNIQUE (host,nonce),
    CHECK (snapshot IS NULL OR answered_at IS NOT NULL)
) STRICT, WITHOUT ROWID;

CREATE INDEX managed_status_refresh_queue ON managed_status_refreshes(host,expires_at,nonce);

-- Answers are visible only during the fresh window. Later writes for the same
-- host discard expired answer bodies while preserving its consumed nonces.
CREATE INDEX managed_status_answer_cleanup ON managed_status_refreshes(host,expires_at)
    WHERE snapshot IS NOT NULL;
