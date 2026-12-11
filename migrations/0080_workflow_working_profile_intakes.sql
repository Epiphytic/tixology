-- Bind the existing working profile to its initial state and intake event.
CREATE TABLE workflow_working_profile_intakes (
    digest TEXT NOT NULL PRIMARY KEY REFERENCES workflow_working_profiles(digest),
    initial_state TEXT NOT NULL CHECK (length(initial_state) > 0),
    intake_transition TEXT NOT NULL CHECK (length(intake_transition) > 0),
    ordinal INTEGER NOT NULL CHECK (ordinal = 1)
) STRICT, WITHOUT ROWID;

INSERT INTO workflow_working_profile_intakes (digest, initial_state, intake_transition, ordinal)
VALUES (
    'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91',
    'https://tixology.dev/workflows/reviewed-build#design-scoped',
    'https://tixology.dev/workflows/reviewed-build#accept-phase-transition',
    1
);

CREATE TRIGGER workflow_working_profile_intake_no_insert
BEFORE INSERT ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_update
BEFORE UPDATE ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_delete
BEFORE DELETE ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;
