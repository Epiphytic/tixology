CREATE TABLE task_lifecycle_pins (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL
) STRICT;

CREATE INDEX knowledge_policy_lifecycle_effective
ON knowledge_policy_revisions (effective_at)
WHERE policy -> '$.lifecycle' IS NOT NULL;

CREATE TABLE task_lifecycle_review_evidence (
    task_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    binding TEXT NOT NULL,
    criteria TEXT NOT NULL CHECK (json_valid(criteria)),
    reviewer TEXT NOT NULL,
    event_id TEXT NOT NULL,
    PRIMARY KEY (task_id, binding)
) STRICT;
