-- Register the exact held successor as an inert sealed candidate after 0082.
-- Staging and execution also require the exact opt-in build binding and a
-- signed staged admission for this immutable package.
CREATE TABLE working_held_successor_qualification_assertion (
    accepted INTEGER NOT NULL CHECK (accepted = 1)
);

INSERT INTO working_held_successor_qualification_assertion
SELECT (SELECT COUNT(*) FROM workflow_working_profiles) = 1
    AND EXISTS (SELECT 1 FROM workflow_working_profiles
        WHERE digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91' AND approval_gate = 0)
    AND (SELECT COUNT(*) FROM workflow_working_profile_intakes) = 1
    AND EXISTS (SELECT 1 FROM workflow_working_profile_intakes
        WHERE digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
          AND initial_state = 'https://tixology.dev/workflows/reviewed-build#design-scoped'
          AND intake_transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
          AND ordinal = 1)
    AND NOT EXISTS (SELECT 1 FROM workflow_working_profile_capabilities);

DROP TRIGGER workflow_working_profile_no_insert;
DROP TRIGGER workflow_working_profile_no_update;
DROP TRIGGER workflow_working_profile_no_delete;
DROP TRIGGER workflow_working_profile_intake_no_insert;
DROP TRIGGER workflow_working_profile_intake_no_update;
DROP TRIGGER workflow_working_profile_intake_no_delete;
DROP TRIGGER workflow_working_profile_capability_no_insert;
DROP TRIGGER workflow_working_profile_capability_no_update;
DROP TRIGGER workflow_working_profile_capability_no_delete;

INSERT INTO workflow_working_profiles (digest, approval_gate)
VALUES ('7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805', 0);

INSERT INTO workflow_working_profile_intakes (digest, initial_state, intake_transition, ordinal)
VALUES (
    '7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805',
    'https://tixology.dev/workflows/reviewed-build#design-scoped',
    'https://tixology.dev/workflows/reviewed-build#accept-phase-transition',
    1
);

INSERT INTO workflow_working_profile_capabilities (digest, capability)
VALUES ('7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805', 'explicit-integration-hold');

CREATE TRIGGER workflow_working_profile_no_insert
BEFORE INSERT ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_no_update
BEFORE UPDATE ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_no_delete
BEFORE DELETE ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_insert
BEFORE INSERT ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_update
BEFORE UPDATE ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_delete
BEFORE DELETE ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_insert
BEFORE INSERT ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_update
BEFORE UPDATE ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_delete
BEFORE DELETE ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

DROP TABLE working_held_successor_qualification_assertion;
