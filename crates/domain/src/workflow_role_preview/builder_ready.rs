use super::{
    ARTIFACT_READY, BUILDER, EnrollmentBinding, Failure, FreshBuilderClaim, Operation, stale,
};
use crate::{
    validate_id, workflow_events::digest_json, workflow_registry::PHASE_CHILD_PREVIEW_DIGEST,
};
use serde_json::{Value, json};

const DEFAULT_PAGE_SIZE: usize = 32;
const MAX_PAGE_SIZE: usize = 64;
const EXAMINATION_BUDGET: usize = 128;
const MAX_QUERY_BYTES: usize = 512;
const CURSOR_VERSION: &str = "v1";

struct Page<'a> {
    limit: usize,
    cursor: Option<&'a str>,
}

impl<'a> Page<'a> {
    fn parse(route: &'a str) -> Result<Self, Failure> {
        let Some((_, query)) = route.split_once('?') else {
            return Ok(Self {
                limit: DEFAULT_PAGE_SIZE,
                cursor: None,
            });
        };
        let invalid = || Failure::bad_request("invalid builder-ready pagination query");
        if query.len() > MAX_QUERY_BYTES {
            return Err(invalid());
        }
        let mut limit = None;
        let mut cursor = None;
        for parameter in query.split('&') {
            let (key, value) = parameter.split_once('=').ok_or_else(invalid)?;
            match key {
                "limit" if limit.is_none() => {
                    limit = Some(
                        value
                            .parse::<usize>()
                            .ok()
                            .filter(|parsed| {
                                (1..=MAX_PAGE_SIZE).contains(parsed) && parsed.to_string() == value
                            })
                            .ok_or_else(invalid)?,
                    );
                }
                "cursor" if cursor.is_none() && !value.is_empty() => cursor = Some(value),
                _ => return Err(invalid()),
            }
        }
        Ok(Self {
            limit: limit.unwrap_or(DEFAULT_PAGE_SIZE),
            cursor,
        })
    }
}

impl Operation<'_> {
    fn ready_cursor_binding(&self, grant_id: &str) -> String {
        digest_json(
            b"tixology-builder-ready-cursor-v1\0",
            &json!([self.project, self.req.principal, grant_id]),
        )
    }

    fn ready_cursor(&self, grant_id: &str) -> String {
        let binding = self.ready_cursor_binding(grant_id);
        format!("{CURSOR_VERSION}.{grant_id}.{binding}")
    }

    fn ready_cursor_position<'a>(&self, cursor: Option<&'a str>) -> Result<&'a str, Failure> {
        let Some(cursor) = cursor else {
            return Ok("");
        };
        let invalid = || Failure::bad_request("invalid builder-ready cursor for this scope");
        let mut parts = cursor.split('.');
        let (Some(CURSOR_VERSION), Some(grant_id), Some(binding), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid());
        };
        validate_id(grant_id).map_err(|_| invalid())?;
        if binding != self.ready_cursor_binding(grant_id)
            || self
                .query(
                    "SELECT 1 AS owned FROM grants WHERE id = ?1 AND recipient = ?2",
                    &[json!(grant_id), json!(self.req.principal)],
                )?
                .is_empty()
        {
            return Err(invalid());
        }
        Ok(grant_id)
    }

    fn ready_builder_candidate(
        &self,
        grant_id: &str,
        checked_package: &mut bool,
    ) -> Result<Option<Value>, Failure> {
        // Resolve only an exact node on the candidate's branch, never a prefix scan.
        let Some(current) = self
            .query(
                "SELECT node.id, COALESCE(work.effective_revision, node.version) AS revision
                 FROM grants grant JOIN nodes node ON node.path = grant.branch
                 JOIN task_workflow_pins pin ON pin.task_id = node.id AND pin.digest = ?2
                 LEFT JOIN task_work_state work ON work.task_id = node.id
                 WHERE grant.id = ?1",
                &[json!(grant_id), json!(PHASE_CHILD_PREVIEW_DIGEST)],
            )?
            .pop()
        else {
            return Ok(None);
        };
        let task = current["id"].as_str().ok_or_else(Failure::internal)?;
        let node = self.preview_read_node(task)?;
        if !*checked_package {
            if self.preview_pin_digest(task)?.as_deref() != Some(PHASE_CHILD_PREVIEW_DIGEST) {
                return Err(stale());
            }
            *checked_package = true;
        }
        let revision = current["revision"]
            .as_i64()
            .filter(|value| *value > 0)
            .ok_or_else(Failure::internal)?;
        let binding = EnrollmentBinding {
            task: task.to_owned(),
            digest: PHASE_CHILD_PREVIEW_DIGEST.to_owned(),
            revision,
        };
        let scope = self.scoped_rework_builder(&binding, &node, None, grant_id)?;
        let attempt = scope.rework.as_ref().ok_or_else(Failure::internal)?.attempt;
        let lease = self.fresh_builder_lease(
            &node,
            &binding,
            &scope,
            FreshBuilderClaim {
                attempt,
                state: ARTIFACT_READY,
                expected_generation: None,
                lease_seconds: 1,
            },
        )?;
        Ok(Some(json!({
            "task_id": node.id,
            "path": node.path,
            "priority": node.priority,
            "workflow_digest": binding.digest,
            "expected_revision": revision,
            "expected_state": ARTIFACT_READY,
            "role": BUILDER,
            "attempt": attempt,
            "enrollment_grant_id": grant_id,
            "expected_generation": lease.generation - 1,
        })))
    }

    pub(crate) fn ready_preview_builders(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let page = Page::parse(&self.req.route)?;
        let after = self.ready_cursor_position(page.cursor)?;
        let candidates = self.query(
            "SELECT id FROM grants INDEXED BY grants_builder_ready_seek
             WHERE recipient = ?1 AND id > ?2 AND tree = 'task' AND actions = 4
               AND delegable = 0 AND parent_id IS NOT NULL AND revoked_at IS NULL
             ORDER BY id LIMIT ?3",
            &[
                json!(self.req.principal),
                json!(after),
                json!(EXAMINATION_BUDGET + 1),
            ],
        )?;
        let mut tasks = Vec::new();
        let mut next_cursor = None;
        let mut checked_package = false;
        for (index, candidate) in candidates.iter().take(EXAMINATION_BUDGET).enumerate() {
            let grant_id = candidate["id"].as_str().ok_or_else(Failure::internal)?;
            match self.ready_builder_candidate(grant_id, &mut checked_package) {
                Ok(Some(task)) => tasks.push(task),
                Ok(None) => {}
                Err(error) if matches!(error.status, 403 | 404 | 409) => {}
                Err(error) => return Err(error),
            }
            if tasks.len() == page.limit || index + 1 == EXAMINATION_BUDGET {
                if index + 1 < candidates.len() {
                    next_cursor = Some(self.ready_cursor(grant_id));
                }
                break;
            }
        }
        Ok(json!({ "tasks": tasks, "next_cursor": next_cursor }))
    }
}
