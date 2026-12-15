CREATE TABLE finding_capture_receipts (
    principal TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    parent_id TEXT NOT NULL,
    source_id TEXT,
    response TEXT NOT NULL CHECK (json_valid(response)),
    PRIMARY KEY (principal, request_key)
);
