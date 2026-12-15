-- Preserve the last turn identity at the time a handoff is recorded.
ALTER TABLE task_progress_handoffs ADD COLUMN comment_anchor TEXT
    CHECK (comment_anchor IS NULL OR (
        json_valid(comment_anchor) AND json_type(comment_anchor) = 'array'
        AND json_array_length(comment_anchor) IN (0, 3)
    ));
