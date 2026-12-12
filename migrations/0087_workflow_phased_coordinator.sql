-- Register the exact phased coordinator profile. Its digest must also be
-- enabled by the preview build and staged through a signed admission.
DROP TRIGGER workflow_working_profile_no_insert;
DROP TRIGGER workflow_working_profile_intake_no_insert;
DROP TRIGGER workflow_working_profile_capability_no_insert;

INSERT INTO workflow_working_profiles (digest, approval_gate) VALUES
    ('ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d', 0);
INSERT INTO workflow_working_profile_intakes (digest, initial_state, intake_transition, ordinal) VALUES
    ('ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d',
     'https://tixology.dev/workflows/reviewed-build#design-scoped',
     'https://tixology.dev/workflows/reviewed-build#accept-phase-transition', 1);
INSERT INTO workflow_working_profile_capabilities (digest, capability) VALUES
    ('ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d', 'explicit-integration-hold');

CREATE TRIGGER workflow_working_profile_no_insert
BEFORE INSERT ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_insert
BEFORE INSERT ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_insert
BEFORE INSERT ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

-- Freeze the closest phase when a tix is pinned. A deeper phase created later
-- cannot acquire the coordinator role or move a builder into a different slot.
CREATE VIEW workflow_phased_current_owners AS
SELECT member.task_id, phase.id AS phase_id, phase.accepted_by
FROM workflow_phase_members member
JOIN workflow_phases phase ON phase.id = member.phase_id
JOIN nodes task ON task.id = member.task_id
WHERE substr(task.path, 1, length(phase.path)) = phase.path
AND NOT EXISTS (
    SELECT 1 FROM workflow_phase_members nested
    JOIN workflow_phases child ON child.id = nested.phase_id
    WHERE nested.task_id = member.task_id AND length(child.path) > length(phase.path)
      AND substr(child.path, 1, length(phase.path)) = phase.path
      AND substr(task.path, 1, length(child.path)) = child.path
);

CREATE TABLE workflow_phased_coordinator_owners (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES task_workflow_pins(task_id) ON DELETE CASCADE,
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    coordinator TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX workflow_phased_coordinator_slots
ON workflow_phased_coordinator_owners(phase_id, task_id);

CREATE TRIGGER workflow_phased_coordinator_pin
AFTER INSERT ON task_workflow_pins
WHEN NEW.digest = 'ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d'
BEGIN
    INSERT INTO workflow_phased_coordinator_owners (task_id, phase_id, coordinator)
    SELECT task_id, phase_id, accepted_by
    FROM workflow_phased_current_owners WHERE task_id = NEW.task_id AND accepted_by IS NOT NULL;
    SELECT RAISE(ABORT, 'phased coordinator requires an accepted owning phase')
    WHERE NOT EXISTS (
        SELECT 1 FROM workflow_phased_coordinator_owners WHERE task_id = NEW.task_id
    );
END;

CREATE TRIGGER workflow_phased_coordinator_owner_immutable
BEFORE UPDATE ON workflow_phased_coordinator_owners
BEGIN SELECT RAISE(ABORT, 'phased coordinator ownership is immutable'); END;

CREATE TRIGGER workflow_phased_coordinator_owner_no_delete
BEFORE DELETE ON workflow_phased_coordinator_owners
BEGIN SELECT RAISE(ABORT, 'phased coordinator ownership is immutable'); END;

-- Only the current lease of a builder in an active stage can occupy a slot.
-- Look up leases within the phase instead of scanning historical retirements.
CREATE VIEW workflow_phased_active_builders AS
SELECT owner.phase_id, lease.task_id, lease.effective_expires_at
FROM workflow_phased_coordinator_owners owner
JOIN task_workflow_pins pin ON pin.task_id = owner.task_id
JOIN workflow_working_effective_leases lease ON lease.task_id = owner.task_id
WHERE lease.digest = pin.digest
  AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
  AND pin.state IN (
      'https://tixology.dev/workflows/reviewed-build#claimed',
      'https://tixology.dev/workflows/reviewed-build#in-progress',
      'https://tixology.dev/workflows/reviewed-build#hold-requested'
  )
  AND lease.generation = (
      SELECT MAX(candidate.generation)
      FROM workflow_working_role_leases candidate
      WHERE candidate.task_id = lease.task_id AND candidate.role = lease.role
  );

CREATE TRIGGER workflow_phased_coordinator_builder_capacity
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.digest = 'ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d'
  AND NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder'
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phased_coordinator_owners owner
      WHERE owner.task_id = NEW.task_id AND NOT EXISTS (
          SELECT 1 FROM workflow_phased_active_builders sibling
          WHERE sibling.phase_id = owner.phase_id AND sibling.task_id != NEW.task_id
            AND sibling.effective_expires_at > NEW.recorded_at
      )
  )
BEGIN SELECT RAISE(ABORT, 'phased coordinator builder capacity is occupied'); END;

CREATE TRIGGER workflow_phased_coordinator_dispatch
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.digest = 'ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d'
  AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phased_coordinator_owners
      WHERE task_id = NEW.task_id AND coordinator = NEW.actor
  )
BEGIN SELECT RAISE(ABORT, 'phased dispatch requires the pinned coordinator'); END;
