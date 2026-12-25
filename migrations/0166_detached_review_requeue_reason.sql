ALTER TABLE task_detached_review ADD COLUMN requeue_reason TEXT CHECK (
    requeue_reason IS NULL OR requeue_reason IN ('changes_requested', 'resumed', 'acceptance_invalidated')
);
