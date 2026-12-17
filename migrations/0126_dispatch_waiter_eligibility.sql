CREATE TABLE workflow_dispatch_waiter_eligibility (
    actor TEXT NOT NULL,
    phase_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    eligibility_revision INTEGER NOT NULL,
    work_revision INTEGER NOT NULL,
    PRIMARY KEY (actor, phase_id, stage),
    FOREIGN KEY (actor, phase_id, stage)
        REFERENCES workflow_dispatch_waiters(actor, phase_id, stage) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
