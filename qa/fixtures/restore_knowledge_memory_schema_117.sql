DROP TABLE IF EXISTS workflow_dispatch_waiter_eligibility;
DROP TABLE IF EXISTS project_eligibility_policy_revisions;
DROP TABLE IF EXISTS task_secret_authoring_policy;

DROP TABLE IF EXISTS task_completion_suggestions;

DROP TABLE IF EXISTS phase_plan_receipts;

-- Rewind a disposable schema 118 fixture before the signed upgrade test.
ALTER TABLE knowledge_memory_lifecycle DROP COLUMN meaningful_revision;
ALTER TABLE knowledge_memory_lifecycle DROP COLUMN origin_session;
ALTER TABLE knowledge_memory_lifecycle DROP COLUMN criticality;
ALTER TABLE knowledge_memory DROP COLUMN review_session;
ALTER TABLE knowledge_memory DROP COLUMN last_change_session;
ALTER TABLE knowledge_memory DROP COLUMN revision_session;
ALTER TABLE knowledge_memory DROP COLUMN origin_session;
ALTER TABLE knowledge_memory DROP COLUMN new_until;
ALTER TABLE knowledge_memory DROP COLUMN new_for;
ALTER TABLE knowledge_memory DROP COLUMN meaningful_at;
ALTER TABLE knowledge_memory DROP COLUMN meaningful_revision;
ALTER TABLE knowledge_memory DROP COLUMN published_at;
ALTER TABLE knowledge_memory DROP COLUMN criticality;
