CREATE TABLE IF NOT EXISTS deployment_anchors (
    generation INTEGER PRIMARY KEY,
    principal TEXT NOT NULL UNIQUE,
    configured_version INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS deployment_anchors_version ON deployment_anchors(configured_version);

CREATE TABLE IF NOT EXISTS deployment_version (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL,
    ledger TEXT NOT NULL
);
INSERT INTO deployment_version VALUES (1, 0, lower(hex(randomblob(32)))) ON CONFLICT(singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS deployment_revisions (
    version INTEGER PRIMARY KEY,
    revision TEXT NOT NULL
);
INSERT INTO deployment_revisions VALUES (0, lower(hex(randomblob(32)))) ON CONFLICT(version) DO NOTHING;

CREATE TABLE IF NOT EXISTS deployment_grants (
    sequence INTEGER PRIMARY KEY,
    generation INTEGER NOT NULL REFERENCES deployment_anchors(generation),
    id TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    parent_id TEXT,
    issuer TEXT NOT NULL,
    recipient TEXT NOT NULL,
    project TEXT,
    branch TEXT,
    actions INTEGER,
    expires_at INTEGER,
    delegable INTEGER NOT NULL,
    depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 32),
    UNIQUE (generation, id),
    FOREIGN KEY (generation, parent_id) REFERENCES deployment_grants(generation, id)
);
CREATE INDEX IF NOT EXISTS deployment_grants_parent ON deployment_grants(generation, parent_id);
CREATE INDEX IF NOT EXISTS deployment_grants_recipient ON deployment_grants(generation, recipient);

CREATE TABLE IF NOT EXISTS deployment_revocations (
    principal TEXT PRIMARY KEY NOT NULL,
    revoked_at INTEGER NOT NULL,
    version INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS deployment_revocations_version ON deployment_revocations(version);

CREATE TABLE IF NOT EXISTS deployment_grant_revocations (
    generation INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL,
    PRIMARY KEY (generation, grant_id),
    FOREIGN KEY (generation, grant_id) REFERENCES deployment_grants(generation, id)
);

CREATE TABLE IF NOT EXISTS deployment_role_audit (
    generation INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('bootstrap', 'recover', 'enroll')),
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    at INTEGER NOT NULL,
    PRIMARY KEY (generation, grant_id),
    FOREIGN KEY (generation, grant_id) REFERENCES deployment_grants(generation, id)
);

CREATE TABLE IF NOT EXISTS consumed_events (
    id TEXT NOT NULL PRIMARY KEY,
    valid_until INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS consumed_events_valid_until ON consumed_events(valid_until);

-- Implicit deployment grants inherit the new project action set. Advance the
-- ledger once so existing projections refresh from the original grant masks.
CREATE TABLE IF NOT EXISTS deployment_schema (
    version INTEGER PRIMARY KEY
);
UPDATE deployment_version SET version = version + 1
    WHERE version > 0 AND NOT EXISTS (SELECT 1 FROM deployment_schema WHERE version = 1);
INSERT INTO deployment_revisions
    SELECT version, lower(hex(randomblob(32))) FROM deployment_version
    WHERE NOT EXISTS (SELECT 1 FROM deployment_schema WHERE version = 1)
    ON CONFLICT(version) DO NOTHING;
INSERT INTO deployment_schema VALUES (1) ON CONFLICT(version) DO NOTHING;

-- Adapt unrestricted deployment grant lineages to the same read-only authority
-- queries that enforce scoped manager operations inside a project.
DROP VIEW IF EXISTS grants;
CREATE VIEW grants AS
SELECT 'deployment-' || d.token || '-task' AS id,
       'deployment-' || parent.token || '-task' AS parent_id,
       d.issuer, d.recipient, 'task' AS tree, '/task/' AS branch,
       64 AS actions, d.expires_at, d.delegable, d.depth,
       d.depth AS deployment_depth, coalesce(anchor.revoked_at, revocation.revoked_at) AS revoked_at
FROM deployment_grants d
JOIN deployment_anchors anchor USING (generation)
LEFT JOIN deployment_grants parent ON parent.generation=d.generation AND parent.id=d.parent_id
LEFT JOIN deployment_grant_revocations revocation
    ON revocation.generation=d.generation AND revocation.grant_id=d.id
WHERE d.project IS NULL AND d.branch IS NULL AND d.actions IS NULL
  AND d.generation=(SELECT max(generation) FROM deployment_anchors);

CREATE VIEW IF NOT EXISTS revoked_keys AS
SELECT principal FROM deployment_revocations UNION SELECT principal FROM deployment_anchors;

CREATE TABLE IF NOT EXISTS secret_designations (
    scope_kind INTEGER NOT NULL CHECK(scope_kind=0),
    scope_path TEXT NOT NULL CHECK(scope_path='/task/'),
    reference TEXT NOT NULL, manager TEXT NOT NULL, grant_id TEXT NOT NULL,
    purpose TEXT NOT NULL, max_ttl INTEGER NOT NULL, recipients TEXT NOT NULL,
    PRIMARY KEY(scope_kind,scope_path,reference,manager)
);
CREATE TABLE IF NOT EXISTS secret_checkouts (
    scope_kind INTEGER NOT NULL, scope_path TEXT NOT NULL, reference TEXT NOT NULL,
    manager TEXT NOT NULL, generation TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL,
    PRIMARY KEY(scope_kind,scope_path,reference),
    FOREIGN KEY(scope_kind,scope_path,reference,manager)
        REFERENCES secret_designations(scope_kind,scope_path,reference,manager) ON DELETE CASCADE
);
-- A root has no inherited references to block.
CREATE VIEW IF NOT EXISTS secret_blocks AS
SELECT scope_kind, scope_path, reference FROM secret_designations WHERE 0;
-- Refresh projections to include secrets authority in implicit task roots.
UPDATE deployment_version SET version = version + 1
    WHERE version > 0 AND NOT EXISTS (SELECT 1 FROM deployment_schema WHERE version = 2);
INSERT INTO deployment_revisions
    SELECT version, lower(hex(randomblob(32))) FROM deployment_version
    WHERE NOT EXISTS (SELECT 1 FROM deployment_schema WHERE version = 2)
    ON CONFLICT(version) DO NOTHING;
INSERT INTO deployment_schema VALUES (2) ON CONFLICT(version) DO NOTHING;

-- The ledger's grants view already carries each deployment parent. The
-- shared ancestry query uses this relation only for flattened project rows.
CREATE VIEW IF NOT EXISTS projected_grant_parents AS
SELECT NULL AS grant_id, NULL AS parent_id WHERE 0;

-- Signed access requests are separate from deployment grants and projections.
CREATE TABLE IF NOT EXISTS deployment_iam_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    origin TEXT NOT NULL,
    principal TEXT NOT NULL,
    project TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    document TEXT NOT NULL CHECK (json_valid(document)),
    request_sha256 TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    state TEXT NOT NULL CHECK (state IN ('pending','approved','denied','cancelled')),
    link_secret TEXT UNIQUE,
    human_code TEXT UNIQUE,
    decided_by TEXT,
    decided_at INTEGER,
    UNIQUE (origin, principal, operation_id),
    CHECK ((state='pending' AND link_secret IS NOT NULL AND human_code IS NOT NULL
               AND decided_by IS NULL AND decided_at IS NULL)
        OR (state!='pending' AND link_secret IS NULL AND human_code IS NULL
               AND decided_by IS NOT NULL AND decided_at IS NOT NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS iam_requests_by_requester ON deployment_iam_requests(origin,principal,created_at);
CREATE INDEX IF NOT EXISTS iam_requests_by_project ON deployment_iam_requests(origin,project,state,expires_at);
CREATE INDEX IF NOT EXISTS iam_requests_by_origin ON deployment_iam_requests(origin,created_at);

CREATE TRIGGER IF NOT EXISTS iam_request_immutable_binding
BEFORE UPDATE OF request_id,origin,principal,project,operation_id,document,request_sha256,created_at,expires_at
ON deployment_iam_requests
BEGIN
    SELECT RAISE(ABORT,'IAM request binding is immutable');
END;
CREATE TRIGGER IF NOT EXISTS iam_request_terminal
BEFORE UPDATE ON deployment_iam_requests WHEN OLD.state!='pending'
BEGIN
    SELECT RAISE(ABORT,'IAM request is already terminal');
END;

CREATE TABLE IF NOT EXISTS deployment_iam_source_epoch (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    hour INTEGER NOT NULL,
    salt TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS deployment_iam_source_counts (
    source TEXT PRIMARY KEY NOT NULL,
    count INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS iam_requests_prunable
    ON deployment_iam_requests (
        CASE WHEN state='pending' THEN expires_at ELSE decided_at END
    ) WHERE state IN ('pending','cancelled');

-- Reviewed requests consume their handoff and append exactly one audit entry.
CREATE TABLE IF NOT EXISTS deployment_iam_decisions (
    origin TEXT NOT NULL,
    actor TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    request_id TEXT NOT NULL UNIQUE REFERENCES deployment_iam_requests(request_id),
    event_id TEXT NOT NULL UNIQUE,
    decision TEXT NOT NULL CHECK(decision IN ('approved','denied')),
    review_digest TEXT NOT NULL,
    proposal TEXT NOT NULL CHECK(json_valid(proposal)),
    proof_sha256 TEXT NOT NULL,
    generation INTEGER NOT NULL,
    parent_id TEXT NOT NULL,
    grant_id TEXT,
    recipient TEXT NOT NULL,
    project TEXT NOT NULL,
    scope TEXT NOT NULL,
    at INTEGER NOT NULL,
    parent_snapshot TEXT NOT NULL CHECK(json_valid(parent_snapshot)),
    receipt TEXT NOT NULL CHECK(json_valid(receipt)),
    PRIMARY KEY(origin, actor, operation_id),
    CHECK ((decision='approved') = (grant_id IS NOT NULL))
) STRICT;
CREATE TRIGGER IF NOT EXISTS iam_decision_no_update
BEFORE UPDATE ON deployment_iam_decisions
BEGIN
    SELECT RAISE(ABORT,'IAM decision audit is immutable');
END;
CREATE TRIGGER IF NOT EXISTS iam_decision_no_delete
BEFORE DELETE ON deployment_iam_decisions
BEGIN
    SELECT RAISE(ABORT,'IAM decision audit is immutable');
END;

-- A device proof contains only public principals and a consumed signed event ID.
CREATE TABLE IF NOT EXISTS deployment_device_proofs (
    device TEXT NOT NULL,
    owner TEXT NOT NULL,
    generation INTEGER NOT NULL REFERENCES deployment_anchors(generation),
    event_id TEXT,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY(device, owner)
) STRICT;
CREATE INDEX IF NOT EXISTS deployment_device_proofs_expiry ON deployment_device_proofs(expires_at);
CREATE INDEX IF NOT EXISTS deployment_device_proofs_owner ON deployment_device_proofs(owner, expires_at);

-- Device identity is never reused across deployment generations.
CREATE TABLE IF NOT EXISTS deployment_devices (
    device TEXT PRIMARY KEY,
    owner TEXT NOT NULL CHECK(owner <> device),
    generation INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    proof_event_id TEXT NOT NULL,
    enrolled_at INTEGER NOT NULL,
    enrolled_by TEXT NOT NULL,
    enrollment_event_id TEXT NOT NULL,
    revoked_at INTEGER,
    revoked_by TEXT,
    revocation_event_id TEXT,
    FOREIGN KEY(generation, grant_id) REFERENCES deployment_grants(generation, id)
) STRICT;
CREATE INDEX IF NOT EXISTS deployment_devices_owner ON deployment_devices(owner, enrolled_at);

CREATE TABLE IF NOT EXISTS deployment_human_owners (
    owner TEXT PRIMARY KEY NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_human_home_devices (
    device TEXT PRIMARY KEY NOT NULL REFERENCES deployment_devices(device),
    owner TEXT NOT NULL REFERENCES deployment_human_owners(owner)
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_human_homes (
    owner TEXT PRIMARY KEY NOT NULL,
    project TEXT UNIQUE NOT NULL
) STRICT;

-- Deployment directory authority is independent of project data authority.
CREATE TABLE IF NOT EXISTS deployment_agents (
    generation INTEGER NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    owner TEXT NOT NULL,
    PRIMARY KEY (generation, id)
);

CREATE TABLE IF NOT EXISTS deployment_agent_grants (
    generation INTEGER NOT NULL,
    agent TEXT NOT NULL,
    id TEXT NOT NULL,
    principal TEXT,
    project TEXT,
    minimum_role INTEGER,
    actions INTEGER NOT NULL CHECK (actions BETWEEN 1 AND 15),
    issuer TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked_at INTEGER,
    PRIMARY KEY (generation, agent, id),
    FOREIGN KEY (generation, agent) REFERENCES deployment_agents (generation, id),
    CHECK ((principal IS NOT NULL AND project IS NULL AND minimum_role IS NULL)
        OR (principal IS NULL AND project IS NOT NULL AND minimum_role IS NOT NULL AND minimum_role BETWEEN 1 AND 4))
);

CREATE TABLE IF NOT EXISTS deployment_agent_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL,
    origin TEXT NOT NULL,
    human TEXT NOT NULL,
    device TEXT NOT NULL,
    login TEXT NOT NULL,
    worker TEXT UNIQUE NOT NULL,
    agent TEXT NOT NULL,
    mode TEXT NOT NULL,
    manifest TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    human_proof TEXT NOT NULL,
    worker_proof TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_agent_session_reviews (
    id TEXT PRIMARY KEY NOT NULL,
    login TEXT NOT NULL,
    device TEXT NOT NULL,
    manifest TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS deployment_agent_session_reviews_expiry
    ON deployment_agent_session_reviews(expires_at);

CREATE TABLE IF NOT EXISTS deployment_agent_session_cancellations (
    session TEXT PRIMARY KEY NOT NULL REFERENCES deployment_agent_sessions(id),
    event TEXT NOT NULL,
    proof TEXT NOT NULL,
    cancelled_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_agent_session_audit (
    event TEXT PRIMARY KEY NOT NULL,
    session TEXT NOT NULL REFERENCES deployment_agent_sessions(id),
    operation TEXT NOT NULL,
    project TEXT NOT NULL,
    proof TEXT NOT NULL,
    observed_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS deployment_agent_session_audit_session ON deployment_agent_session_audit(session);

CREATE TABLE IF NOT EXISTS deployment_conversations (
    key TEXT PRIMARY KEY,
    id TEXT NOT NULL,
    origin TEXT NOT NULL,
    generation INTEGER NOT NULL,
    human TEXT NOT NULL,
    agent TEXT NOT NULL,
    project TEXT,
    scope TEXT,
    expires_at INTEGER NOT NULL,
    retention_seconds INTEGER NOT NULL,
    purged INTEGER NOT NULL DEFAULT 0 CHECK (purged IN (0,1)),
    cancelled INTEGER NOT NULL DEFAULT 0 CHECK (cancelled IN (0,1)),
    last_sequence INTEGER NOT NULL DEFAULT 0,
    pruned_through INTEGER NOT NULL DEFAULT 0,
    CHECK ((project IS NULL AND scope IS NULL) OR (project IS NOT NULL AND scope IS NOT NULL)),
    CHECK (last_sequence >= pruned_through)
) STRICT;

CREATE INDEX IF NOT EXISTS deployment_conversations_owner
    ON deployment_conversations (origin,human,generation);

CREATE INDEX IF NOT EXISTS deployment_conversations_expiry
    ON deployment_conversations (expires_at,key) WHERE purged=0;

CREATE TABLE IF NOT EXISTS deployment_conversation_events (
    thread TEXT NOT NULL REFERENCES deployment_conversations(key),
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (thread,seq)
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_conversation_receipts (
    thread TEXT NOT NULL REFERENCES deployment_conversations(key),
    id TEXT NOT NULL,
    actor TEXT NOT NULL,
    kind TEXT NOT NULL,
    digest TEXT NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (thread,id)
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_conversation_actions (
    thread TEXT NOT NULL REFERENCES deployment_conversations(key),
    id TEXT NOT NULL,
    digest TEXT NOT NULL,
    intent TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','ready','finished','held')),
    PRIMARY KEY (thread,id)
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_human_agent_runs (
    run TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL,
    human TEXT NOT NULL,
    agent TEXT NOT NULL,
    worker TEXT NOT NULL,
    session TEXT NOT NULL REFERENCES deployment_agent_sessions(id),
    project TEXT NOT NULL,
    listener TEXT NOT NULL,
    scopes TEXT NOT NULL,
    writable INTEGER NOT NULL CHECK(writable IN (0, 1)),
    epoch INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('queued','running','held','finished','cancelled')),
    current_request TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    idle_until INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS deployment_human_agent_run_active_scope
    ON deployment_human_agent_runs(generation,human,agent,project)
    WHERE state IN ('queued','running','held');

CREATE TABLE IF NOT EXISTS deployment_human_agent_run_requests (
    run TEXT NOT NULL REFERENCES deployment_human_agent_runs(run),
    request TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    enqueued_event TEXT NOT NULL,
    dispatched_event TEXT,
    result_event TEXT,
    outcome TEXT,
    PRIMARY KEY(run, request)
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_human_run_conversation_messages (
    run TEXT NOT NULL,
    request TEXT NOT NULL,
    conversation TEXT NOT NULL,
    message TEXT NOT NULL,
    PRIMARY KEY(run,request),
    FOREIGN KEY(run,request) REFERENCES deployment_human_agent_run_requests(run,request)
) STRICT;

CREATE INDEX IF NOT EXISTS deployment_run_conversation_message
    ON deployment_human_run_conversation_messages (conversation,message);

CREATE TABLE IF NOT EXISTS deployment_listener_pairings (
    id TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    login TEXT NOT NULL,
    human TEXT NOT NULL,
    device TEXT NOT NULL,
    generation INTEGER NOT NULL,
    simulator_project TEXT,
    intent TEXT,
    manifest TEXT,
    worker TEXT UNIQUE,
    review TEXT,
    worker_proof TEXT,
    stopped INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX IF NOT EXISTS deployment_listener_pairings_expiry
    ON deployment_listener_pairings(expires_at);
CREATE INDEX IF NOT EXISTS deployment_listener_pairings_human
    ON deployment_listener_pairings(human,expires_at);

CREATE TABLE IF NOT EXISTS deployment_listener_readiness (
    pairing TEXT PRIMARY KEY REFERENCES deployment_listener_pairings(id) ON DELETE CASCADE,
    observed_at INTEGER NOT NULL,
    cold INTEGER NOT NULL CHECK (cold IN (0,1)),
    warm INTEGER NOT NULL CHECK (warm IN (0,1)),
    declined_request TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_listener_jobs (
    pairing TEXT NOT NULL REFERENCES deployment_listener_pairings(id) ON DELETE CASCADE,
    request TEXT NOT NULL,
    session TEXT NOT NULL,
    project TEXT NOT NULL,
    conversation TEXT NOT NULL,
    message TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued','picked','done','held')),
    PRIMARY KEY(pairing,request),
    UNIQUE(pairing,conversation,message)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS deployment_listener_job_active
    ON deployment_listener_jobs(pairing) WHERE state IN ('queued','picked');

CREATE TABLE IF NOT EXISTS deployment_conversation_attachments (
    conversation TEXT NOT NULL REFERENCES deployment_conversations(key),
    id TEXT NOT NULL,
    source_project TEXT NOT NULL,
    artifact TEXT NOT NULL,
    sha256 TEXT,
    media_type TEXT,
    size_bytes INTEGER,
    sensitive INTEGER,
    retained INTEGER NOT NULL DEFAULT 0 CHECK (retained IN (0,1)),
    prepared_until INTEGER,
    owner TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    detached INTEGER NOT NULL DEFAULT 0 CHECK (detached IN (0,1)),
    message TEXT,
    sequence INTEGER,
    release_at INTEGER,
    PRIMARY KEY (conversation,id)
) STRICT;
CREATE INDEX IF NOT EXISTS deployment_conversation_attachments_release
    ON deployment_conversation_attachments(release_at) WHERE release_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS deployment_conversation_attachments_source
    ON deployment_conversation_attachments(source_project,artifact) WHERE detached=0;
CREATE INDEX IF NOT EXISTS deployment_conversation_attachments_prepare
    ON deployment_conversation_attachments(prepared_until) WHERE prepared_until IS NOT NULL AND detached=0;

CREATE TABLE IF NOT EXISTS deployment_attachment_delegations (
    id TEXT PRIMARY KEY NOT NULL,
    conversation TEXT NOT NULL REFERENCES deployment_conversations(key),
    project TEXT NOT NULL,
    origin TEXT NOT NULL,
    generation INTEGER NOT NULL,
    human TEXT NOT NULL,
    device TEXT NOT NULL,
    recipient TEXT NOT NULL,
    login TEXT NOT NULL,
    ttl INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1))
) STRICT;
CREATE INDEX IF NOT EXISTS deployment_attachment_delegations_thread
    ON deployment_attachment_delegations(conversation,expires_at);

CREATE TABLE IF NOT EXISTS deployment_delegated_attachments (
    conversation TEXT NOT NULL,
    attachment TEXT NOT NULL,
    delegation TEXT NOT NULL REFERENCES deployment_attachment_delegations(id),
    attached_by TEXT NOT NULL,
    PRIMARY KEY (conversation, attachment),
    FOREIGN KEY (conversation,attachment) REFERENCES deployment_conversation_attachments(conversation,id)
) STRICT;

CREATE TABLE IF NOT EXISTS deployment_delegation_shared_attachments (
    delegation TEXT NOT NULL REFERENCES deployment_attachment_delegations(id),
    attachment TEXT NOT NULL,
    digest TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY (delegation,attachment)
) STRICT;


CREATE TABLE IF NOT EXISTS deployment_attachment_source_epochs (
    project TEXT NOT NULL,artifact TEXT NOT NULL,revision INTEGER NOT NULL,
    PRIMARY KEY(project,artifact)
) STRICT;
CREATE TRIGGER IF NOT EXISTS deployment_attachment_source_epoch_insert AFTER INSERT ON deployment_conversation_attachments
BEGIN
    INSERT INTO deployment_attachment_source_epochs VALUES (NEW.source_project,NEW.artifact,1)
    ON CONFLICT(project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER IF NOT EXISTS deployment_attachment_source_epoch_delete AFTER DELETE ON deployment_conversation_attachments
BEGIN
    INSERT INTO deployment_attachment_source_epochs VALUES (OLD.source_project,OLD.artifact,1)
    ON CONFLICT(project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER IF NOT EXISTS deployment_attachment_source_epoch_update AFTER UPDATE ON deployment_conversation_attachments
BEGIN
    INSERT INTO deployment_attachment_source_epochs VALUES (NEW.source_project,NEW.artifact,1)
    ON CONFLICT(project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO deployment_attachment_source_epochs VALUES (OLD.source_project,OLD.artifact,1)
    ON CONFLICT(project,artifact) DO UPDATE SET revision=revision+1;
END;

-- A sealed chat fence survives an ambiguous source retirement response.
CREATE TABLE IF NOT EXISTS deployment_attachment_retirement_fences (
    project TEXT NOT NULL, artifact TEXT NOT NULL, operation TEXT NOT NULL,
    expires_at INTEGER, PRIMARY KEY(project,artifact)
) STRICT;
CREATE TRIGGER IF NOT EXISTS deployment_attachment_retirement_insert
BEFORE INSERT ON deployment_conversation_attachments
WHEN EXISTS(SELECT 1 FROM deployment_attachment_retirement_fences f
    WHERE f.project=NEW.source_project AND f.artifact=NEW.artifact
      AND (f.expires_at IS NULL OR f.expires_at>unixepoch()))
BEGIN SELECT RAISE(ABORT,'attachment source is retiring'); END;
CREATE TRIGGER IF NOT EXISTS deployment_attachment_retirement_update
BEFORE UPDATE ON deployment_conversation_attachments
WHEN NEW.detached=0 AND EXISTS(SELECT 1 FROM deployment_attachment_retirement_fences f
    WHERE f.project=NEW.source_project AND f.artifact=NEW.artifact
      AND (f.expires_at IS NULL OR f.expires_at>unixepoch()))
BEGIN SELECT RAISE(ABORT,'attachment source is retiring'); END;


CREATE TABLE IF NOT EXISTS deployment_attachment_retirement_closed (
    project TEXT NOT NULL,operation TEXT NOT NULL,PRIMARY KEY(project,operation)
) STRICT;
CREATE TRIGGER IF NOT EXISTS deployment_attachment_retirement_close
BEFORE DELETE ON deployment_attachment_retirement_fences
BEGIN
    INSERT INTO deployment_attachment_retirement_closed VALUES(OLD.project,OLD.operation)
    ON CONFLICT DO NOTHING;
END;
