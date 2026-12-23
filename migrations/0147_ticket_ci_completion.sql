-- A passing request is the current request for the effective, acknowledged
-- revision with verified passes on the latest attempt of all required checks.
CREATE VIEW ticket_ci_passing_requests AS
SELECT q.task_id, q.request_id
FROM ticket_ci_requests q
JOIN ticket_ci_plans p ON p.digest=q.plan_digest
JOIN nodes n ON n.id=q.task_id
LEFT JOIN task_work_state w ON w.task_id=n.id
WHERE json_type(p.document,'$.execution')='object'
  AND q.revision=coalesce(w.effective_revision,n.version)
  AND w.pending_revision IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM ticket_ci_requests newer
      WHERE newer.task_id=q.task_id AND newer.sequence>q.sequence
  )
  AND EXISTS (
      SELECT 1 FROM ticket_ci_dispatch d
      WHERE d.request_id=q.request_id AND d.required=1
  )
  AND NOT EXISTS (
      SELECT 1 FROM ticket_ci_dispatch d
      WHERE d.request_id=q.request_id AND d.required=1
        AND NOT EXISTS (
            SELECT 1 FROM ticket_ci_runs r
            JOIN ticket_ci_assignments a USING(run_id)
            JOIN ticket_ci_receipts c USING(run_id)
            WHERE r.request_id=d.request_id AND r.check_id=d.check_id
              AND c.verified_outcome='passed'
              AND NOT EXISTS (
                  SELECT 1 FROM ticket_ci_runs newer
                  WHERE newer.request_id=r.request_id AND newer.check_id=r.check_id
                    AND newer.attempt>r.attempt
              )
        )
  );

CREATE TRIGGER nodes_ticket_ci_completion_guard
BEFORE UPDATE OF task_open ON nodes
WHEN OLD.task_open=1 AND NEW.task_open=0
  AND EXISTS (
      SELECT 1 FROM ticket_ci_requests q JOIN ticket_ci_plans p ON p.digest=q.plan_digest
      WHERE q.task_id=OLD.id AND json_type(p.document,'$.execution')='object'
  )
  AND NOT EXISTS (
      SELECT 1 FROM ticket_ci_passing_requests WHERE task_id=OLD.id
  )
  -- Unsuccessful resolution writes its event before closing the node and
  -- leaves completion unset. Reopening removes it from the current view.
  AND NOT EXISTS (
      SELECT 1 FROM task_resolution_current resolution
      WHERE resolution.task_id=OLD.id AND resolution.node_version=OLD.version
        AND resolution.outcome IN ('duplicate','obsolete','rejected','superseded')
        AND NOT EXISTS (
            SELECT 1 FROM task_state completed
            WHERE completed.task_id=OLD.id AND completed.completed_at IS NOT NULL
        )
  )
BEGIN
    SELECT RAISE(ABORT, 'required CI checks have not passed');
END;

CREATE TABLE ticket_ci_reruns (
    run_id TEXT PRIMARY KEY REFERENCES ticket_ci_assignments(run_id),
    authorized_by TEXT NOT NULL,
    authorized_at INTEGER NOT NULL
) STRICT;
