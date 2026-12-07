ALTER TABLE workflow_pin_migrations ADD COLUMN source_transition TEXT;

-- The existing append-only audit and receipt guards preserve this composite link.
DROP TRIGGER workflow_pin_migrations_guard;
CREATE TRIGGER workflow_pin_migrations_guard BEFORE INSERT ON workflow_pin_migrations
WHEN NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id
    LEFT JOIN task_work_state work ON work.task_id = pin.task_id
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.old_digest AND pin.state = NEW.state
      AND pin.migration_generation = NEW.generation - 1
      AND node.task_open = 1 AND node.accepted_by IS NOT NULL
      AND work.pending_revision IS NULL
      AND COALESCE(work.effective_revision, node.version) = NEW.work_revision
) OR EXISTS (
    SELECT 1 FROM workflow_pin_migrations WHERE task_id = NEW.task_id AND old_digest = NEW.new_digest
) OR (SELECT workflow_id FROM workflow_packages WHERE digest = NEW.old_digest) IS NOT NEW.workflow_id
  OR (SELECT workflow_id FROM workflow_packages WHERE digest = NEW.new_digest) IS NOT NEW.workflow_id
  OR NOT EXISTS (
    SELECT 1 FROM workflow_activations
    WHERE workflow_id = NEW.workflow_id AND generation = NEW.activation_generation AND digest = NEW.new_digest
      AND generation = (SELECT MAX(generation) FROM workflow_activations WHERE workflow_id = NEW.workflow_id)
)
OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM workflow_enrollment_grants WHERE task_id = NEW.task_id)
OR (SELECT COUNT(*) FROM workflow_transition_receipts WHERE task_id = NEW.task_id)
    <> (NEW.source_transition IS NOT NULL)
OR CASE WHEN NEW.source_transition IS NULL THEN
    (NEW.workflow_id, NEW.state) NOT IN (
        ('https://tixology.dev/workflows/predetermined-tree',
         'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'),
        ('https://tixology.dev/workflows/suggestion-pool',
         'https://tixology.dev/workflows/reviewed-build#suggestion-review')
    )
ELSE NOT EXISTS (
    SELECT 1 FROM workflow_transition_receipts source
    WHERE source.task_id = NEW.task_id AND source.transition = NEW.source_transition
      AND source.to_state = NEW.state AND source.work_revision = NEW.work_revision
      AND source.to_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
      AND (NEW.workflow_id, source.transition, source.from_state) IN (
        ('https://tixology.dev/workflows/predetermined-tree',
         'https://tixology.dev/workflows/reviewed-build#accept-phase-transition',
         'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'),
        ('https://tixology.dev/workflows/suggestion-pool',
         'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition',
         'https://tixology.dev/workflows/reviewed-build#suggestion-review')
      )
      AND (source.digest = NEW.old_digest OR EXISTS (
        SELECT 1 FROM workflow_pin_migrations previous
        WHERE previous.task_id = NEW.task_id AND previous.generation = NEW.generation - 1
          AND previous.new_digest = NEW.old_digest AND previous.state = NEW.state
          AND previous.work_revision = NEW.work_revision
          AND previous.source_transition = source.transition
      ))
) END
BEGIN
    SELECT RAISE(ABORT, 'workflow pin migration does not match the current pin or activation');
END;

-- REPLACE can bypass DELETE triggers when recursive triggers are disabled.
CREATE TRIGGER workflow_transition_receipts_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND transition = NEW.transition
) OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
) OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.to_state
)
BEGIN
    SELECT RAISE(ABORT, 'workflow transition receipt conflicts with the current pin or a prior receipt');
END;
