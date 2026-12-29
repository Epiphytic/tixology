CREATE TABLE workflow_phase_retirements (
    phase_id TEXT PRIMARY KEY REFERENCES workflow_phases(id),
    superseded_by_phase_id TEXT REFERENCES workflow_phases(id)
        CHECK (superseded_by_phase_id IS NULL OR superseded_by_phase_id <> phase_id),
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence TEXT NOT NULL CHECK (json_valid(evidence) AND json_type(evidence) = 'array'),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL
);

CREATE INDEX workflow_phase_retirements_replacement
    ON workflow_phase_retirements(superseded_by_phase_id)
    WHERE superseded_by_phase_id IS NOT NULL;

CREATE TRIGGER workflow_phase_retirements_no_update
BEFORE UPDATE ON workflow_phase_retirements
BEGIN
    SELECT RAISE(ABORT, 'workflow phase retirements are immutable');
END;

CREATE TRIGGER workflow_phase_retirements_no_delete
BEFORE DELETE ON workflow_phase_retirements
BEGIN
    SELECT RAISE(ABORT, 'workflow phase retirements are immutable');
END;

DROP VIEW workflow_blocked_phase_edges;
CREATE VIEW workflow_blocked_phase_edges AS
SELECT edge.consumer_id, edge.producer_id
FROM workflow_phase_prerequisites edge
JOIN workflow_phases producer ON producer.id = edge.producer_id
WHERE producer.stage IS NOT 'verified_integration'
  AND (producer.stage IS NOT 'review_approved' OR edge.override_revision IS NULL
       OR edge.override_revision IS NOT producer.revision)
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_retirements retired
      WHERE retired.phase_id IN (edge.consumer_id, edge.producer_id)
  );
