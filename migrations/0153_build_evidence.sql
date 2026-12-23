CREATE TABLE build_evidence (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES ticket_ci_runs(run_id),
    producer TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('upload','ci_log','manifest','provenance')),
    artifact_iri TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    predicate TEXT NOT NULL,
    proof TEXT NOT NULL,
    published_at INTEGER NOT NULL,
    retain_until INTEGER NOT NULL
) STRICT;
CREATE INDEX build_evidence_run ON build_evidence(run_id,kind);

CREATE TABLE build_evidence_pins (
    evidence_id TEXT NOT NULL REFERENCES build_evidence(id),
    id TEXT NOT NULL,
    owner TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
    PRIMARY KEY (evidence_id,id)
) STRICT;
CREATE INDEX build_evidence_pin_deadline ON build_evidence_pins(evidence_id,expires_at) WHERE revoked=0;

CREATE TABLE build_evidence_readers (
    run_id TEXT NOT NULL REFERENCES ticket_ci_runs(run_id),
    id TEXT NOT NULL,
    principal TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
    PRIMARY KEY (run_id,id)
) STRICT;
CREATE INDEX build_evidence_read_by_principal ON build_evidence_readers(run_id,principal,expires_at) WHERE revoked=0;

CREATE TABLE build_evidence_log_sizes (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES ticket_ci_runs(run_id),
    size INTEGER NOT NULL CHECK (size >= 0)
) STRICT;
