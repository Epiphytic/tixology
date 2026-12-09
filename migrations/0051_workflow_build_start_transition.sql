-- Keep NULL for the receipts issued before this migration.
ALTER TABLE workflow_attempt_build_starts ADD COLUMN transition TEXT;

CREATE TRIGGER workflow_build_start_transition_insert
BEFORE INSERT ON workflow_attempt_build_starts
WHEN NEW.transition IS NOT 'https://tixology.dev/workflows/reviewed-build#start-build-transition'
BEGIN
    SELECT RAISE(ABORT, 'invalid workflow build start transition');
END;
