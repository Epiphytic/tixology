-- Bounded, metadata-only replay for successful signed operator restores.
CREATE TABLE ticket_archive_restore_receipts (
    sequence INTEGER PRIMARY KEY,
    principal TEXT NOT NULL,
    operation_id TEXT NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 128),
    task_id TEXT NOT NULL,
    node_version INTEGER NOT NULL CHECK (node_version > 0),
    original_digest TEXT NOT NULL CHECK (
        length(original_digest) = 64 AND original_digest NOT GLOB '*[^0-9a-f]*'
    ),
    restored_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > restored_at),
    UNIQUE (principal, operation_id)
) STRICT;
CREATE INDEX ticket_archive_restore_receipt_expiry ON ticket_archive_restore_receipts(expires_at);
