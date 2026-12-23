CREATE TABLE conversation_action_receipts (
    thread TEXT NOT NULL,
    action_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    human TEXT NOT NULL,
    worker TEXT NOT NULL,
    run TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    required_paths TEXT NOT NULL,
    response TEXT NOT NULL,
    completed_at INTEGER NOT NULL,
    PRIMARY KEY (thread,action_id)
) STRICT;
