CREATE TABLE task_detached_review (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id),
    path TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    generation TEXT NOT NULL REFERENCES task_claim_acquisitions(generation),
    revision INTEGER NOT NULL,
    artifact_head TEXT,
    evidence TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('awaiting_review', 'reviewing', 'held', 'accepted', 'requeued', 'completed')),
    next_owner TEXT,
    reviewer TEXT,
    review_generation TEXT,
    review_expires_at INTEGER,
    merge_commit TEXT
);

CREATE INDEX task_detached_review_queue ON task_detached_review(path)
    WHERE state IN ('awaiting_review', 'reviewing', 'held', 'accepted');
CREATE INDEX task_detached_review_deadline ON task_detached_review(review_expires_at)
    WHERE state = 'reviewing';

CREATE TABLE task_detached_review_receipts (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    operation_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    response TEXT NOT NULL,
    PRIMARY KEY (task_id, operation_id)
);

DROP VIEW task_watch_state;
CREATE VIEW task_watch_state AS
SELECT n.id, n.path, l.expires_at,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN l.task_id IS NOT NULL THEN 'claimed'
            WHEN r.state IN ('awaiting_review', 'reviewing', 'held', 'accepted') THEN r.state
            ELSE 'open' END AS status
FROM nodes n
LEFT JOIN task_state s ON s.task_id = n.id
LEFT JOIN task_leases l ON l.task_id = n.id
LEFT JOIN task_detached_review r ON r.task_id = n.id
WHERE substr(n.path, 1, 6) = '/task/';
