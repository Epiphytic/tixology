-- All qualified working pins use disabled tix approval. Keep the transition
-- and lease views for historical rows. Reject new events for the gated edge.
CREATE TRIGGER workflow_working_disabled_approval_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition'
BEGIN SELECT RAISE(ABORT, 'working technical approval gate is disabled'); END;
