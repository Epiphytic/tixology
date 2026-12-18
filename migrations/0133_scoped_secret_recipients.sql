CREATE TABLE scoped_secret_recipients (
    recipient TEXT NOT NULL PRIMARY KEY,
    ticket TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    lease_generation TEXT NOT NULL,
    reference TEXT NOT NULL,
    binding TEXT NOT NULL,
    revoked_at INTEGER,
    superseded_at INTEGER
);

CREATE UNIQUE INDEX scoped_secret_recipients_current
ON scoped_secret_recipients(ticket, lease_generation, reference)
WHERE superseded_at IS NULL;
