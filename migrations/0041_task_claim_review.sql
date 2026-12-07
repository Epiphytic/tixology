CREATE TABLE task_claim_review_dispositions (
    task_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    reviewer TEXT NOT NULL CHECK (reviewer <> owner),
    decision TEXT NOT NULL CHECK (decision IN ('accepted', 'changes_requested', 'deferred')),
    merge_commit TEXT,
    evidence TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, owner, claim_id, turn_id),
    FOREIGN KEY (task_id, owner, claim_id, turn_id)
        REFERENCES task_turn_updates(task_id, owner, claim_id, turn_id),
    CHECK ((decision = 'accepted') = (merge_commit IS NOT NULL))
);

CREATE TABLE task_claim_review_consumptions (
    task_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    consumed_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, owner, claim_id, turn_id),
    FOREIGN KEY (task_id, owner, claim_id, turn_id)
        REFERENCES task_claim_review_dispositions(task_id, owner, claim_id, turn_id)
);
