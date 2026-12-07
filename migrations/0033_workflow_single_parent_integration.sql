DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5',
                   '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8') AS supports_rework,
       version IN ('2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.8') AS supports_integration,
       version = '2.0.0-role-lease-preview.4' AS supports_classic_integration,
       version = '2.0.0-role-lease-preview.8' AS supports_single_parent_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold,
       version = '2.0.0-role-lease-preview.6' AS supports_task_authorization,
       version IN ('2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8') AS supports_build_dispatch
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                  '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8');

CREATE TABLE workflow_attempt_single_parent_integration_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    transition TEXT NOT NULL,
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL,
    authorization_event TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    base_repository_id TEXT NOT NULL,
    head_repository_id TEXT NOT NULL,
    pull_request_id TEXT NOT NULL,
    pull_request_number TEXT NOT NULL,
    pull_state TEXT NOT NULL DEFAULT 'closed' CHECK (pull_state = 'closed'),
    pull_merged INTEGER NOT NULL DEFAULT 1 CHECK (pull_merged = 1),
    pull_head TEXT NOT NULL,
    merge_commit TEXT NOT NULL CHECK (length(merge_commit) = 40 AND merge_commit NOT GLOB '*[^0-9a-f]*'),
    first_parent TEXT NOT NULL,
    merge_parent_count INTEGER NOT NULL CHECK (merge_parent_count = 1),
    merge_tree TEXT NOT NULL CHECK (length(merge_tree) = 40 AND merge_tree NOT GLOB '*[^0-9a-f]*'),
    reviewed_head_tree TEXT NOT NULL CHECK (reviewed_head_tree = merge_tree),
    target_tip TEXT NOT NULL CHECK (length(target_tip) = 40 AND target_tip NOT GLOB '*[^0-9a-f]*'),
    target_contains_merge INTEGER NOT NULL CHECK (target_contains_merge = 1),
    report_merged_at INTEGER NOT NULL CHECK (
        typeof(report_merged_at) = 'integer' AND report_merged_at >= 0 AND report_merged_at % 1000000 = 0
    ),
    verification_method TEXT NOT NULL CHECK (verification_method = 'githubSingleParentReviewedTreeAttestation'),
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, attempt, event_id),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, authorization_event)
        REFERENCES workflow_attempt_integration_authorizations(task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, role, generation)
        REFERENCES workflow_attempt_integration_claims(task_id, attempt, role, generation)
);

CREATE INDEX workflow_attempt_single_parent_integration_receipts_event ON workflow_attempt_single_parent_integration_receipts(event_id);

-- The normalized readback is historical. A single parent has no second parent.
CREATE VIEW workflow_attempt_integration_results AS
SELECT task_id, attempt, transition, digest, work_revision, from_state, to_state, role, generation,
       authorization_event, actor, grant_id, authority_lineage, repository_id, target_ref, base_repository_id,
       head_repository_id, pull_request_id, pull_request_number, pull_state, pull_merged, pull_head,
       merge_commit, first_parent, second_parent, merge_parent_count, merge_tree, reviewed_head_tree,
       target_tip, target_contains_merge, report_merged_at, verification_method, event_id, idempotency_key,
       request_digest, evidence_digest, recorded_at, 'classic' AS merge_method
FROM workflow_attempt_integration_receipts
UNION ALL
SELECT task_id, attempt, transition, digest, work_revision, from_state, to_state, role, generation,
       authorization_event, actor, grant_id, authority_lineage, repository_id, target_ref, base_repository_id,
       head_repository_id, pull_request_id, pull_request_number, pull_state, pull_merged, pull_head,
       merge_commit, first_parent, NULL AS second_parent, merge_parent_count, merge_tree, reviewed_head_tree,
       target_tip, target_contains_merge, report_merged_at, verification_method, event_id, idempotency_key,
       request_digest, evidence_digest, recorded_at, 'single_parent' AS merge_method
FROM workflow_attempt_single_parent_integration_receipts;

DROP VIEW workflow_integration_operation_keys;
CREATE VIEW workflow_integration_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_authorizations
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_claims
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_receipts
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_single_parent_integration_receipts;

DROP VIEW workflow_attempt_operation_events;
CREATE VIEW workflow_attempt_operation_events AS
SELECT event_id FROM (
    SELECT event_id FROM workflow_transition_receipts
    UNION ALL
    SELECT event_id FROM workflow_role_lease_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_receipts
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_attempt_review_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_review_receipts
    UNION ALL
    SELECT event_id FROM workflow_rework_enrollments
    UNION ALL
    SELECT workflow_event_id FROM task_handoffs WHERE workflow_event_id IS NOT NULL
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_task_integration_targets
    UNION ALL
    SELECT event_id FROM workflow_integration_authority
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_authorizations
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_claims
    UNION ALL
    SELECT event_id FROM (
        SELECT event_id FROM workflow_attempt_integration_receipts
        UNION ALL
        SELECT event_id FROM workflow_attempt_single_parent_integration_receipts
    )
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_hold_authority
    UNION ALL
    SELECT event_id FROM workflow_attempt_holds
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_checkpoints
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_resolutions WHERE kind = 'expired_unconfirmed'
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_resumes
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_task_authorization_authority
    UNION ALL
    SELECT event_id FROM workflow_task_authorization_requests
    UNION ALL
    SELECT event_id FROM workflow_task_authorization_decisions
    UNION ALL
    SELECT event_id FROM workflow_attempt_build_starts
    UNION ALL
    SELECT event_id FROM workflow_attempt_dispatch_receipts
);

DROP VIEW workflow_current_integration_context;
CREATE VIEW workflow_current_integration_context AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state, node.path,
       attempt.enrollment_event, artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256,
       snapshot.actor AS builder, snapshot.authority_lineage AS builder_lineage,
       snapshot.enrollment_issuer, snapshot.acceptance_actor, intake.actor AS intake_actor, intake.authority_lineage AS intake_lineage,
       ontology.event_id AS ontology_event, ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
       technical.event_id AS technical_event, technical.actor AS technical_actor,
       technical.authority_lineage AS technical_lineage, technical.recorded_at AS technical_recorded_at,
       target.provider, target.host, target.repository_id, target.repository_owner, target.repository_name, target.target_ref,
       dispatch.actor AS dispatcher, dispatch.authority_lineage AS dispatch_lineage, dispatch.event_id AS dispatch_event
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_integration
JOIN workflow_task_integration_targets target ON target.task_id = attempt.task_id AND target.digest = attempt.digest
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.enrollment_event = attempt.enrollment_event
JOIN workflow_attempt_builder_evidence snapshot ON snapshot.task_id = attempt.task_id AND snapshot.attempt = attempt.attempt
    AND snapshot.digest = attempt.digest AND snapshot.work_revision = attempt.work_revision
    AND snapshot.actor = enrollment.actor AND snapshot.grant_id = enrollment.grant_id
    AND snapshot.enrollment_event = enrollment.enrollment_event AND snapshot.intake_event = enrollment.intake_event
    AND snapshot.enrollment_issuer = enrollment.enrollment_issuer AND snapshot.acceptance_actor = enrollment.acceptance_actor
JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id AND intake.digest = attempt.digest
    AND intake.work_revision = attempt.work_revision AND intake.event_id = snapshot.intake_event
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
JOIN workflow_attempt_receipts build ON build.task_id = attempt.task_id AND build.attempt = attempt.attempt
    AND build.digest = attempt.digest AND build.work_revision = attempt.work_revision
    AND build.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
    AND build.actor = snapshot.actor AND build.grant_id = snapshot.grant_id AND build.generation = snapshot.generation
    AND build.event_id = snapshot.event_id AND build.recorded_at = snapshot.recorded_at
JOIN workflow_attempt_artifacts artifact ON artifact.task_id = attempt.task_id AND artifact.attempt = attempt.attempt
    AND artifact.event_id = build.artifact_event
JOIN workflow_attempt_review_receipts ontology ON ontology.task_id = attempt.task_id AND ontology.attempt = attempt.attempt
    AND ontology.digest = attempt.digest AND ontology.work_revision = attempt.work_revision
    AND ontology.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
    AND ontology.enrollment_event = attempt.enrollment_event AND ontology.artifact_event = artifact.event_id
    AND ontology.base = artifact.base AND ontology.head = artifact.head AND ontology.sha256 = artifact.sha256
JOIN workflow_attempt_review_receipts technical ON technical.task_id = attempt.task_id AND technical.attempt = attempt.attempt
    AND technical.digest = attempt.digest AND technical.work_revision = attempt.work_revision
    AND technical.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
    AND technical.enrollment_event = attempt.enrollment_event AND technical.artifact_event = artifact.event_id
    AND technical.base = artifact.base AND technical.head = artifact.head AND technical.sha256 = artifact.sha256
    AND technical.ontology_event = ontology.event_id
JOIN workflow_attempt_pin_applications approved ON approved.task_id = technical.task_id AND approved.attempt = technical.attempt
    AND approved.event_id = technical.event_id AND approved.transition = technical.transition
    AND approved.recorded_at = technical.recorded_at
LEFT JOIN workflow_attempt_dispatch_receipts dispatch ON package.supports_single_parent_integration
    AND dispatch.task_id = attempt.task_id AND dispatch.attempt = attempt.attempt
    AND dispatch.digest = attempt.digest AND dispatch.work_revision = attempt.work_revision
    AND dispatch.enrollment_event = attempt.enrollment_event AND dispatch.generation = build.generation
    AND dispatch.artifact_event = artifact.event_id
    AND dispatch.base = artifact.base AND dispatch.head = artifact.head AND dispatch.sha256 = artifact.sha256
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    AND build.recorded_at <= dispatch.recorded_at AND dispatch.recorded_at <= ontology.recorded_at
LEFT JOIN workflow_attempt_pin_applications dispatch_applied ON dispatch_applied.task_id = dispatch.task_id
    AND dispatch_applied.attempt = dispatch.attempt AND dispatch_applied.event_id = dispatch.event_id
    AND dispatch_applied.transition = dispatch.transition AND dispatch_applied.recorded_at = dispatch.recorded_at
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
  AND (NOT package.supports_single_parent_integration OR dispatch_applied.event_id IS NOT NULL)
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

DROP TRIGGER workflow_attempt_integration_authorizations_guard;
CREATE TRIGGER workflow_attempt_integration_authorizations_guard BEFORE INSERT ON workflow_attempt_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_integration_authorizations WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_integration_context context
    JOIN workflow_integration_designated_grants leaf ON leaf.task_id = context.task_id AND leaf.branch = context.path
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt
      AND context.digest = NEW.digest AND context.work_revision = NEW.work_revision
      AND context.artifact_event = NEW.artifact_event AND context.base = NEW.base
      AND context.head = NEW.head AND context.sha256 = NEW.sha256
      AND context.ontology_event = NEW.ontology_event AND context.technical_event = NEW.technical_event
      AND context.repository_id = NEW.repository_id AND context.target_ref = NEW.target_ref
      AND NEW.base_repository_id = context.repository_id AND NEW.head_repository_id = context.repository_id
      AND context.technical_recorded_at <= NEW.recorded_at
      AND leaf.kind = 'maintainer' AND leaf.actor = NEW.actor AND leaf.grant_id = NEW.grant_id
      AND leaf.recorded_at <= NEW.recorded_at
      AND (leaf.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.grant_expires_at)
      AND NEW.actor NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor,
                           context.intake_actor, context.ontology_actor, context.technical_actor)
      AND NEW.actor IS NOT context.dispatcher
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration authorization needs exact current review and maintainer authority');
END;

DROP VIEW workflow_current_integrator_authority;
CREATE VIEW workflow_current_integrator_authority AS
SELECT context.task_id, context.attempt, context.digest, context.work_revision, context.state,
       context.base, context.head, context.repository_id, context.target_ref,
       authorization.event_id AS authorization_event, authorization.recorded_at AS authorized_at,
       authorization.pull_request_id, authorization.pull_request_number,
       maintainer.grant_expires_at AS maintainer_expires_at,
       integrator.grant_id, integrator.actor, integrator.grant_expires_at, integrator.recorded_at AS designated_at
FROM workflow_current_integration_context context
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = context.task_id
    AND authorization.attempt = context.attempt AND authorization.digest = context.digest
    AND authorization.work_revision = context.work_revision AND authorization.artifact_event = context.artifact_event
    AND authorization.base = context.base AND authorization.head = context.head AND authorization.sha256 = context.sha256
    AND authorization.ontology_event = context.ontology_event AND authorization.technical_event = context.technical_event
    AND authorization.repository_id = context.repository_id AND authorization.target_ref = context.target_ref
JOIN workflow_integration_designated_grants maintainer ON maintainer.task_id = context.task_id
    AND maintainer.kind = 'maintainer' AND maintainer.grant_id = authorization.grant_id
    AND maintainer.actor = authorization.actor AND maintainer.branch = context.path
JOIN workflow_integration_designated_grants integrator ON integrator.task_id = context.task_id
    AND integrator.kind = 'integrator' AND integrator.branch = context.path
WHERE integrator.actor NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor, context.intake_actor,
                               context.ontology_actor, context.technical_actor, authorization.actor)
  AND authorization.actor IS NOT context.dispatcher AND integrator.actor IS NOT context.dispatcher;

DROP TRIGGER workflow_attempt_integration_claims_guard;
CREATE TRIGGER workflow_attempt_integration_claims_guard BEFORE INSERT ON workflow_attempt_integration_claims
WHEN NEW.role <> 'https://tixology.dev/workflows/reviewed-build#integrator'
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_integrator_authority authority
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.state = NEW.state AND authority.authorization_event = NEW.authorization_event
      AND authority.actor = NEW.actor AND authority.grant_id = NEW.grant_id
      AND authority.authorized_at <= NEW.recorded_at AND authority.designated_at <= NEW.recorded_at
      AND (authority.maintainer_expires_at IS NULL OR NEW.recorded_at / 1000000 < authority.maintainer_expires_at)
      AND (authority.grant_expires_at IS NULL OR NEW.authority_expires_at <= authority.grant_expires_at)
      AND (NEW.authority_expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < NEW.authority_expires_at)
      AND (NEW.expires_at - NEW.recorded_at BETWEEN 1000000 AND 300000000
           OR (NEW.expires_at - NEW.recorded_at BETWEEN 1 AND 999999 AND NEW.expires_at % 1000000 = 0
               AND NEW.expires_at / 1000000 = NEW.authority_expires_at))
)
OR NEW.generation - 1 <> COALESCE((
    SELECT MAX(generation) FROM workflow_attempt_integration_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
), 0)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_integration_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
      AND generation = NEW.generation - 1 AND expires_at > NEW.recorded_at
)
OR EXISTS (SELECT 1 FROM workflow_attempt_integration_results WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration lease conflicts with current authority, generation or operation key');
END;

DROP TRIGGER workflow_attempt_integration_receipts_guard;
CREATE TRIGGER workflow_attempt_integration_receipts_guard BEFORE INSERT ON workflow_attempt_integration_receipts
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
OR NEW.role <> 'https://tixology.dev/workflows/reviewed-build#integrator'
OR NEW.to_state <> 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
OR NOT EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_classic_integration
)
OR EXISTS (SELECT 1 FROM workflow_attempt_integration_results WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_integration_lease lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision AND lease.state = NEW.from_state
      AND lease.role = NEW.role AND lease.generation = NEW.generation AND lease.authorization_event = NEW.authorization_event
      AND lease.actor = NEW.actor AND lease.grant_id = NEW.grant_id AND lease.authority_lineage = NEW.authority_lineage
      AND lease.repository_id = NEW.repository_id AND lease.target_ref = NEW.target_ref
      AND lease.repository_id = NEW.base_repository_id AND lease.repository_id = NEW.head_repository_id
      AND lease.pull_request_id = NEW.pull_request_id AND lease.pull_request_number = NEW.pull_request_number
      AND lease.head = NEW.pull_head AND lease.base = NEW.first_parent AND lease.head = NEW.second_parent
      AND NEW.merge_commit NOT IN (lease.base, lease.head)
      AND lease.authorized_at < NEW.report_merged_at AND NEW.report_merged_at <= NEW.recorded_at
      AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND (lease.maintainer_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.maintainer_expires_at)
      AND (lease.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.grant_expires_at)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration proof requires exact current authorization, lease and merge');
END;

CREATE TRIGGER workflow_attempt_single_parent_integration_receipts_guard BEFORE INSERT ON workflow_attempt_single_parent_integration_receipts
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
OR NEW.role <> 'https://tixology.dev/workflows/reviewed-build#integrator'
OR NEW.to_state <> 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
OR NOT EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_single_parent_integration
)
OR EXISTS (SELECT 1 FROM workflow_attempt_integration_results WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_integration_lease lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision AND lease.state = NEW.from_state
      AND lease.role = NEW.role AND lease.generation = NEW.generation AND lease.authorization_event = NEW.authorization_event
      AND lease.actor = NEW.actor AND lease.grant_id = NEW.grant_id AND lease.authority_lineage = NEW.authority_lineage
      AND lease.repository_id = NEW.repository_id AND lease.target_ref = NEW.target_ref
      AND lease.repository_id = NEW.base_repository_id AND lease.repository_id = NEW.head_repository_id
      AND lease.pull_request_id = NEW.pull_request_id AND lease.pull_request_number = NEW.pull_request_number
      AND lease.head = NEW.pull_head AND lease.base = NEW.first_parent
      AND NEW.merge_commit NOT IN (lease.base, lease.head)
      AND NOT EXISTS (
          SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
          WHERE edge.from_id = NEW.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
      )
      AND lease.authorized_at < NEW.report_merged_at AND NEW.report_merged_at <= NEW.recorded_at
      AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND (lease.maintainer_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.maintainer_expires_at)
      AND (lease.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.grant_expires_at)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow single-parent proof requires exact current authorization, lease and reviewed result');
END;

DROP VIEW workflow_attempt_application_sources;
CREATE VIEW workflow_attempt_application_sources AS
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at FROM workflow_attempt_receipts
UNION ALL
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at FROM workflow_attempt_review_receipts
UNION ALL
SELECT task_id, attempt, digest,
       'https://tixology.dev/workflows/reviewed-build#rework-enrollment',
       'https://tixology.dev/workflows/reviewed-build#artifact-ready', event_id,
       'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition', recorded_at
FROM workflow_rework_enrollments
UNION ALL
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
FROM (
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_integration_receipts
    UNION ALL
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_single_parent_integration_receipts
    UNION ALL
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_dispatch_receipts
);

DROP TRIGGER task_workflow_pins_attempt_state_guard;
CREATE TRIGGER task_workflow_pins_attempt_state_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN NEW.state <> OLD.state
AND EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = OLD.task_id)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_receipts receipt
    JOIN workflow_builder_attempt_authority authority ON authority.task_id = receipt.task_id
        AND authority.attempt = receipt.attempt AND authority.digest = receipt.digest
        AND authority.work_revision = receipt.work_revision AND authority.state = receipt.from_state
        AND authority.holder = receipt.actor AND authority.grant_id = receipt.grant_id
    JOIN workflow_role_lease_claims lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.role = receipt.role AND lease.generation = receipt.generation AND lease.holder = receipt.actor
        AND lease.grant_id = receipt.grant_id AND lease.digest = receipt.digest
        AND lease.work_revision = receipt.work_revision AND lease.state = receipt.from_state
    JOIN workflow_attempt_artifacts artifact ON artifact.task_id = receipt.task_id
        AND artifact.attempt = receipt.attempt AND artifact.event_id = receipt.artifact_event
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
      AND receipt.to_state = CASE WHEN EXISTS (
      SELECT 1 FROM workflow_role_preview_packages WHERE digest = receipt.digest AND supports_build_dispatch
  ) THEN 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
  ELSE 'https://tixology.dev/workflows/reviewed-build#ontology-ready' END
      AND receipt.role = 'https://tixology.dev/workflows/reviewed-build#builder'
      AND receipt.event_id = receipt.artifact_event
      AND (
          NOT EXISTS (SELECT 1 FROM workflow_role_preview_packages WHERE digest = receipt.digest AND supports_build_dispatch)
          OR EXISTS (
          SELECT 1 FROM workflow_build_start_context context
          JOIN workflow_attempt_build_starts start ON start.task_id = context.task_id AND start.attempt = context.attempt
              AND start.generation = context.generation AND start.lease_event = context.lease_event
          WHERE context.task_id = receipt.task_id AND context.attempt = receipt.attempt AND context.digest = receipt.digest
            AND context.work_revision = receipt.work_revision AND context.generation = receipt.generation
            AND context.builder = receipt.actor AND context.builder_grant_id = receipt.grant_id
            AND start.recorded_at <= receipt.recorded_at AND receipt.recorded_at < context.expires_at
            AND (context.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < context.grant_expires_at)
          )
      )
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND lease.generation = (
          SELECT MAX(generation) FROM workflow_role_lease_claims
          WHERE task_id = receipt.task_id AND attempt = receipt.attempt AND role = receipt.role
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_review_receipts receipt
    JOIN workflow_attempt_review_edges edge ON edge.role = receipt.role AND edge.state = receipt.from_state
        AND edge.transition = receipt.transition AND edge.to_state = receipt.to_state
    JOIN workflow_current_review_lease lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.role = receipt.role AND lease.generation = receipt.generation
        AND lease.actor = receipt.actor AND lease.grant_id = receipt.grant_id
        AND lease.authority_lineage = receipt.authority_lineage
        AND lease.digest = receipt.digest AND lease.work_revision = receipt.work_revision
        AND lease.state = receipt.from_state AND (edge.rework = 0 OR (lease.supports_rework AND lease.attempt < 8))
        AND lease.enrollment_event = receipt.enrollment_event AND lease.artifact_event = receipt.artifact_event
        AND lease.base = receipt.base AND lease.head = receipt.head AND lease.sha256 = receipt.sha256
        AND lease.ontology_event IS receipt.ontology_event
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND (lease.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.grant_expires_at)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_rework_enrollments receipt
    JOIN workflow_attempts attempt ON attempt.task_id = receipt.task_id AND attempt.attempt = receipt.attempt
        AND attempt.digest = receipt.digest AND attempt.work_revision = receipt.work_revision
        AND attempt.enrollment_event = receipt.event_id AND attempt.opened_at = receipt.recorded_at
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND OLD.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
      AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_integration_results receipt
    JOIN workflow_role_preview_packages package ON package.digest = receipt.digest
        AND ((package.supports_classic_integration AND receipt.merge_method = 'classic')
             OR (package.supports_single_parent_integration AND receipt.merge_method = 'single_parent'))
    JOIN workflow_current_integration_lease lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.digest = receipt.digest AND lease.work_revision = receipt.work_revision AND lease.state = receipt.from_state
        AND lease.role = receipt.role AND lease.generation = receipt.generation
        AND lease.authorization_event = receipt.authorization_event AND lease.actor = receipt.actor
        AND lease.grant_id = receipt.grant_id AND lease.authority_lineage = receipt.authority_lineage
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
      AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND (lease.maintainer_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.maintainer_expires_at)
      AND (lease.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.grant_expires_at)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_dispatch_receipts receipt
    JOIN workflow_build_dispatch_context context ON context.task_id = receipt.task_id AND context.attempt = receipt.attempt
        AND context.digest = receipt.digest AND context.work_revision = receipt.work_revision
        AND context.enrollment_event = receipt.enrollment_event AND context.generation = receipt.generation
        AND context.artifact_event = receipt.artifact_event AND context.build_start_event = receipt.build_start_event
        AND context.base = receipt.base AND context.head = receipt.head AND context.sha256 = receipt.sha256
        AND context.destination_role = receipt.destination_role
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest AND receipt.from_state = OLD.state
      AND receipt.to_state = NEW.state AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#ontology-ready'
      AND context.committed_at <= receipt.recorded_at
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
END;

DROP TRIGGER workflow_attempt_integration_receipts_apply;
CREATE TRIGGER workflow_attempt_integration_receipts_apply AFTER INSERT ON workflow_attempt_integration_receipts
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_classic_integration
    ) THEN RAISE(ABORT, 'workflow classic receipt requires a classic integration pin') END;
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration receipt did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration receipt did not record exact application') END;
END;

CREATE TRIGGER workflow_attempt_single_parent_integration_receipts_apply AFTER INSERT ON workflow_attempt_single_parent_integration_receipts
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_single_parent_integration
    ) THEN RAISE(ABORT, 'workflow single-parent receipt requires a single-parent integration pin') END;
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 OR NOT EXISTS (
        SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.to_state
    ) THEN RAISE(ABORT, 'workflow integration receipt did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration receipt did not record exact application') END;
END;

CREATE TRIGGER workflow_attempt_single_parent_integration_receipts_no_update BEFORE UPDATE ON workflow_attempt_single_parent_integration_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow single-parent integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_single_parent_integration_receipts_no_delete BEFORE DELETE ON workflow_attempt_single_parent_integration_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow single-parent integration evidence is immutable');
END;
