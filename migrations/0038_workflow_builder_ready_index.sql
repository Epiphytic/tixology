-- The ready cursor seeks within one actor's exact builder leaves. Keep
-- expiry out of the index so it can be checked within the candidate budget.
CREATE INDEX grants_builder_ready_seek ON grants (recipient, id)
WHERE tree = 'task' AND actions = 4 AND delegable = 0
  AND parent_id IS NOT NULL AND revoked_at IS NULL;
