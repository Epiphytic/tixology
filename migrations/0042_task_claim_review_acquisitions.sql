CREATE TABLE task_claim_review_acquisitions (
    task_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    reviewer TEXT NOT NULL CHECK (reviewer <> owner),
    operation_id TEXT NOT NULL,
    review_generation TEXT NOT NULL UNIQUE,
    lease_seconds INTEGER NOT NULL CHECK (lease_seconds BETWEEN 1 AND 900),
    acquired_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at = acquired_at + lease_seconds),
    PRIMARY KEY (task_id, turn_id, reviewer, operation_id),
    FOREIGN KEY (task_id, owner, claim_id, turn_id)
        REFERENCES task_turn_updates(task_id, owner, claim_id, turn_id)
);
CREATE INDEX task_claim_review_acquisitions_current
    ON task_claim_review_acquisitions(task_id, turn_id, expires_at);
ALTER TABLE task_claim_review_dispositions
    ADD COLUMN review_generation TEXT REFERENCES task_claim_review_acquisitions(review_generation);
