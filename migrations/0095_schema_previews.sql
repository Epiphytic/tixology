CREATE TABLE schema_previews (
    actor TEXT NOT NULL,
    id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL,
    PRIMARY KEY (actor,id)
) STRICT, WITHOUT ROWID;
CREATE INDEX schema_previews_expiry ON schema_previews(expires_at);
