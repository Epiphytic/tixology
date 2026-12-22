WITH text_matches AS MATERIALIZED (
    SELECT d.id, d.path
    FROM knowledge_search_fts
    CROSS JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
    WHERE ?5 IS NOT NULL AND knowledge_search_fts MATCH coalesce(?5, '""') AND d.kind = 'ticket'
), visible AS MATERIALIZED (
    SELECT n.id, n.path, n.title, n.version, n.priority, n.accepted_at, n.task_open,
           CASE WHEN json_type(n.document) = 'object'
                  AND (json_type(n.document, '$.ticket_schema_version') IS NULL
                       OR (json_type(n.document, '$.ticket_schema_version') = 'integer'
                           AND n.document ->> '$.ticket_schema_version' = 1))
                THEN n.document END AS fields
    FROM json_each(?1) ranges
    CROSS JOIN nodes n /* path index */ ON n.path >= ranges.value ->> '$[0]' AND n.path < ranges.value ->> '$[1]'
    WHERE substr(n.path, 1, 6) = '/task/' AND /* completion */
      AND (?5 IS NULL OR (n.id, n.path) IN (SELECT id, path FROM text_matches))
      AND (?2 ->> '$.priority' IS NULL OR n.priority = ?2 ->> '$.priority')
      AND (?2 ->> '$.older_than_seconds' IS NULL
           OR n.accepted_at <= ?4 - 1000000 * (?2 ->> '$.older_than_seconds'))
      AND (?2 ->> '$.newer_than_seconds' IS NULL
           OR n.accepted_at >= ?4 - 1000000 * (?2 ->> '$.newer_than_seconds'))
      AND (?2 ->> '$.phase' IS NULL OR EXISTS (
          SELECT 1 FROM workflow_phase_members member
          JOIN workflow_phases phase ON phase.id = member.phase_id
          WHERE member.task_id = n.id AND phase.id = ?2 ->> '$.phase'
            AND substr(n.path, 1, length(phase.path)) = phase.path
            AND EXISTS (SELECT 1 FROM json_each(?8) read
                        WHERE substr(phase.path, 1, length(read.value)) = read.value)
      ))
      AND (?2 ->> '$.blocker' IS NULL OR EXISTS (
          SELECT 1 FROM edges e
          JOIN nodes blocker ON blocker.id = e.to_id
          LEFT JOIN task_state state ON state.task_id = blocker.id
          WHERE e.from_id = n.id AND e.kind = 'depends_on'
            AND blocker.id = ?2 ->> '$.blocker' AND state.completed_at IS NULL
            AND NOT EXISTS (
                SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id = e.to_id
                AND NOT EXISTS (SELECT 1 FROM task_workflow_pins pin WHERE pin.task_id = n.id)
            )
            AND EXISTS (SELECT 1 FROM json_each(?8) read
                        WHERE substr(blocker.path, 1, length(read.value)) = read.value)
      ))
), matching_fields AS MATERIALIZED (
    SELECT id, path, title, version, priority, accepted_at, task_open,
           CASE WHEN fields ->> '$.issue_type' IN
                ('bug','feature','task','epic','chore','investigation','decision')
                THEN fields ->> '$.issue_type' END AS issue_type
    FROM visible
    WHERE (?2 ->> '$.type' IS NULL OR fields ->> '$.issue_type' = ?2 ->> '$.type')
      AND (?2 ->> '$.file' IS NULL OR (
          json_type(fields, '$.files') = 'array'
          AND NOT EXISTS (SELECT 1 FROM json_each(fields, '$.files') WHERE type <> 'text')
          AND EXISTS (SELECT 1 FROM json_each(fields, '$.files') WHERE value = ?2 ->> '$.file')
      ))
      AND (?2 ->> '$.discovery' IS NULL OR
          (json_type(fields, '$.discovery') = 'text' AND fields ->> '$.discovery' = ?2 ->> '$.discovery')
          OR (json_type(fields, '$.discovery') = 'array'
              AND NOT EXISTS (SELECT 1 FROM json_each(fields, '$.discovery') WHERE type <> 'text')
              AND EXISTS (SELECT 1 FROM json_each(fields, '$.discovery') WHERE value = ?2 ->> '$.discovery'))
      )
), activity AS MATERIALIZED (
    SELECT n.*, state.assignee, state.completed_at, lease.owner AS claimant, lease.expires_at,
           review.state AS detached_state, review.owner AS detached_owner,
           review.next_owner, review.reviewer, review.review_expires_at,
           CASE WHEN pin.state GLOB 'https://tixology.dev/workflows/reviewed-build#*'
                THEN substr(pin.state, length('https://tixology.dev/workflows/reviewed-build#') + 1)
           END AS workflow_state,
           CASE WHEN n.task_open = 1 AND pin.task_id IS NOT NULL THEN (
               SELECT json_object('owner', entry.holder, 'expires_at', fences.active_until / 1000000)
               FROM workflow_working_role_leases entry
               JOIN workflow_working_lease_fences fences ON fences.event_id = entry.event_id
               JOIN task_work_state work ON work.task_id = entry.task_id
               WHERE entry.task_id = n.id AND entry.digest = pin.digest
                 AND entry.work_revision = work.effective_revision
                 AND entry.recorded_at <= ?4 AND fences.active_until > ?4
                 AND NOT EXISTS (
                     SELECT 1 FROM workflow_working_role_leases newer
                     WHERE newer.task_id = entry.task_id AND newer.role = entry.role
                       AND newer.generation > entry.generation
                 )
               ORDER BY entry.recorded_at DESC, entry.event_id
               LIMIT 1
           ) END AS working_lease
    FROM matching_fields n
    LEFT JOIN task_state state ON state.task_id = n.id
    LEFT JOIN task_leases lease ON lease.task_id = n.id AND lease.expires_at > ?3
    LEFT JOIN task_detached_review review ON review.task_id = n.id
    LEFT JOIN task_workflow_pins pin ON pin.task_id = n.id
), live AS MATERIALIZED (
    SELECT n.id, n.path, n.title, n.version, n.priority, n.accepted_at, n.task_open, n.issue_type, n.completed_at,
           coalesce(n.claimant, n.working_lease ->> '$.owner',
                    CASE WHEN n.detached_state = 'reviewing' AND n.review_expires_at > ?3
                         THEN n.reviewer END,
                    CASE WHEN n.detached_state IN ('awaiting_review','reviewing','held','accepted')
                         THEN coalesce(n.next_owner, n.detached_owner) END,
                    n.assignee) AS owner,
           coalesce(n.expires_at, n.working_lease ->> '$.expires_at',
                    CASE WHEN n.detached_state = 'reviewing' AND n.review_expires_at > ?3
                         THEN n.review_expires_at END) AS lease_expires_at,
           CASE
               WHEN n.task_open = 0 THEN 'none'
               WHEN n.detached_state = 'reviewing' AND n.review_expires_at <= ?3 THEN 'awaiting_review'
               WHEN n.detached_state IN ('awaiting_review','reviewing','held','accepted') THEN n.detached_state
               WHEN n.workflow_state IN ('on-hold','hold-requested','builder-hold-unconfirmed')
                 OR n.workflow_state GLOB '*-hold-*'
                 OR EXISTS (
                   SELECT 1 FROM workflow_attempt_hold_current hold
                   WHERE hold.task_id = n.id AND hold.status IN ('held','pending')
                     AND hold.attempt = (SELECT max(attempt) FROM workflow_attempts WHERE task_id = n.id)
               ) THEN 'held'
               WHEN n.workflow_state IN ('ontology-in-review','technical-in-review')
                    AND n.working_lease IS NOT NULL THEN 'reviewing'
               WHEN n.workflow_state IN ('ontology-ready','technical-review-ready','ontology-in-review',
                                         'technical-in-review','approval-request-ready','waiting-for-approval')
                   THEN 'awaiting_review'
               ELSE 'none'
           END AS review
    FROM activity n
), classified AS MATERIALIZED (
    SELECT n.*, CASE
        WHEN n.completed_at IS NOT NULL THEN 'completed'
        WHEN n.task_open = 0 THEN 'resolved'
        WHEN EXISTS (SELECT 1 FROM task_deferrals d WHERE d.task_id = n.id AND d.deferred_until > ?3)
            THEN 'deferred'
        WHEN n.review <> 'none' THEN n.review
        WHEN n.lease_expires_at IS NOT NULL THEN 'claimed'
        WHEN EXISTS (
            SELECT 1 FROM edges e LEFT JOIN task_state state ON state.task_id = e.to_id
            WHERE e.from_id = n.id AND e.kind = 'depends_on' AND state.completed_at IS NULL
            AND NOT EXISTS (
                SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id = e.to_id
                AND NOT EXISTS (SELECT 1 FROM task_workflow_pins pin WHERE pin.task_id = n.id)
            )
        ) OR EXISTS (
            SELECT 1 FROM workflow_phase_members member
            JOIN workflow_blocked_phase_edges blocked ON blocked.consumer_id = member.phase_id
            WHERE member.task_id = n.id
        ) THEN 'blocked'
        ELSE 'open'
    END AS status
    FROM live n
    WHERE (?2 ->> '$.owner' IS NULL OR n.owner = ?2 ->> '$.owner')
      AND (?2 ->> '$.review' IS NULL OR n.review = ?2 ->> '$.review')
), filtered AS MATERIALIZED (
    SELECT id, path, title, version, priority, accepted_at, issue_type, owner, lease_expires_at, review, status
    FROM classified
    WHERE ?2 ->> '$.status' IS NULL OR status = ?2 ->> '$.status'
), page AS (
    SELECT * FROM filtered WHERE ?6 IS NULL OR path > ?6 ORDER BY path LIMIT ?7
)
SELECT counts.total, page.*
FROM (SELECT count(*) AS total FROM filtered) counts
LEFT JOIN page ON TRUE
ORDER BY page.path
