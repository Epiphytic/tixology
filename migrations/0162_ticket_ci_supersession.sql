CREATE TABLE ticket_ci_supersessions (
    request_id TEXT PRIMARY KEY REFERENCES ticket_ci_requests(request_id),
    superseded_at INTEGER NOT NULL CHECK (superseded_at > 0)
) STRICT;

CREATE TRIGGER ticket_ci_supersession_cancel
AFTER INSERT ON ticket_ci_supersessions
BEGIN
    INSERT INTO ticket_ci_run_transitions(run_id,step,state,generation,recorded_at)
    SELECT s.run_id,s.step+1,'cancelled',s.generation,NEW.superseded_at
    FROM ticket_ci_runs r JOIN ticket_ci_run_transitions s USING(run_id)
    WHERE r.request_id=NEW.request_id
      AND s.step=(SELECT max(step) FROM ticket_ci_run_transitions WHERE run_id=r.run_id)
      AND s.state IN ('queued','leased','running')
      AND NOT EXISTS (SELECT 1 FROM ticket_ci_receipts WHERE run_id=r.run_id);
END;

DROP VIEW ticket_ci_passing_requests;
CREATE VIEW ticket_ci_passing_requests AS
SELECT q.task_id, q.request_id
FROM ticket_ci_requests q
JOIN ticket_ci_plans p ON p.digest=q.plan_digest
JOIN nodes n ON n.id=q.task_id
LEFT JOIN task_work_state w ON w.task_id=n.id
WHERE json_type(p.document,'$.execution')='object'
  AND q.revision=coalesce(w.effective_revision,n.version)
  AND w.pending_revision IS NULL
  AND NOT EXISTS (SELECT 1 FROM ticket_ci_supersessions s WHERE s.request_id=q.request_id)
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
