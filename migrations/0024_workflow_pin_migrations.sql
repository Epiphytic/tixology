ALTER TABLE task_workflow_pins ADD COLUMN migration_generation INTEGER NOT NULL DEFAULT 0
    CHECK (migration_generation >= 0);

CREATE TABLE workflow_pin_migrations (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    workflow_id TEXT NOT NULL,
    old_digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    new_digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    state TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    activation_generation INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, generation),
    UNIQUE (actor, idempotency_key),
    CHECK (old_digest <> new_digest),
    FOREIGN KEY (workflow_id, activation_generation)
        REFERENCES workflow_activations(workflow_id, generation)
);

CREATE TRIGGER workflow_pin_migrations_no_replace BEFORE INSERT ON workflow_pin_migrations
WHEN EXISTS (
    SELECT 1 FROM workflow_pin_migrations WHERE task_id = NEW.task_id AND generation = NEW.generation
) OR EXISTS (
    SELECT 1 FROM workflow_pin_migrations WHERE actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow pin migrations are append-only');
END;

CREATE TRIGGER workflow_pin_migrations_no_update BEFORE UPDATE ON workflow_pin_migrations
BEGIN
    SELECT RAISE(ABORT, 'workflow pin migrations are append-only');
END;

CREATE TRIGGER workflow_pin_migrations_no_delete BEFORE DELETE ON workflow_pin_migrations
BEGIN
    SELECT RAISE(ABORT, 'workflow pin migrations are append-only');
END;

CREATE TRIGGER workflow_pin_migrations_guard BEFORE INSERT ON workflow_pin_migrations
WHEN NOT EXISTS (
    SELECT 1 FROM task_workflow_pins
    WHERE task_id = NEW.task_id AND digest = NEW.old_digest AND state = NEW.state
      AND migration_generation = NEW.generation - 1
) OR EXISTS (
    SELECT 1 FROM workflow_pin_migrations WHERE task_id = NEW.task_id AND old_digest = NEW.new_digest
) OR (SELECT workflow_id FROM workflow_packages WHERE digest = NEW.old_digest) IS NOT NEW.workflow_id
  OR (SELECT workflow_id FROM workflow_packages WHERE digest = NEW.new_digest) IS NOT NEW.workflow_id
  OR NOT EXISTS (
    SELECT 1 FROM workflow_activations
    WHERE workflow_id = NEW.workflow_id AND generation = NEW.activation_generation AND digest = NEW.new_digest
      AND generation = (SELECT MAX(generation) FROM workflow_activations WHERE workflow_id = NEW.workflow_id)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow pin migration does not match the current pin or activation');
END;

CREATE TRIGGER workflow_pin_migrations_apply AFTER INSERT ON workflow_pin_migrations
BEGIN
    UPDATE task_workflow_pins SET digest = NEW.new_digest, migration_generation = NEW.generation
    WHERE task_id = NEW.task_id;
END;

DROP TRIGGER task_workflow_pins_no_rebind;
CREATE TRIGGER task_workflow_pins_no_rebind
BEFORE UPDATE OF task_id, digest, migration_generation ON task_workflow_pins
WHEN NEW.task_id IS NOT OLD.task_id OR NEW.state IS NOT OLD.state
  OR NEW.enrollment_issuer IS NOT OLD.enrollment_issuer OR NOT EXISTS (
    SELECT 1 FROM workflow_pin_migrations
    WHERE task_id = OLD.task_id AND generation = OLD.migration_generation + 1
      AND generation = NEW.migration_generation AND old_digest = OLD.digest
      AND new_digest = NEW.digest AND state = OLD.state
)
BEGIN
    SELECT RAISE(ABORT, 'workflow digest pins are immutable');
END;

CREATE TRIGGER task_workflow_pins_no_replace BEFORE INSERT ON task_workflow_pins
WHEN NEW.migration_generation <> 0
  OR EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow digest pins are immutable');
END;
