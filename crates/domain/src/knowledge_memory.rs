use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology::redaction::redact_credentials;

use crate::{
    Failure, Operation,
    authority::{APPROVE, READ, SUGGEST, WRITE},
    knowledge_policy::{valid_capability, valid_label, valid_repo_path},
    validate_id,
};

const DEFAULT_TTL: i64 = 30 * 86_400;
const MAX_NEW: i64 = 86_400;
const MAX_TTL: i64 = 365 * 86_400;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_SCOPE_ITEMS: usize = 64;
const MAX_ANCHORS: usize = 16;
const MAX_EVIDENCE: usize = 32;
const MAX_BODY_BYTES: usize = 8192;
pub(super) const MAX_MEMORY_INPUT_BYTES: usize = 16_384;

mod eligibility;
mod lifecycle;
pub use lifecycle::{MEMORY_LIFECYCLE_SCHEMA_VERSION, next_memory_deadline, reap_memory};

const ACTIVE_RECORD: &str = "
SELECT id, scope, body, confidence, evidence, lifetime, author, created_at, expires_at,
       disposition, reviewer, reviewed_at, lifecycle_sequence, challenged, binding_epoch, criticality,
       published_at, meaningful_revision, meaningful_at, new_for, new_until, origin_session, revision_session, last_change_session, review_session
FROM knowledge_memory WHERE id = ?1 AND ended_at IS NULL
    AND (expires_at IS NULL OR expires_at > ?2)";

// Missing or non-task targets remain explicit so a lookup cannot acquire
// broader visibility if an authorization anchor disappears.
const MEMORY_PATHS: &str = "
SELECT n.path FROM json_each(?1) ticket
  LEFT JOIN nodes n ON n.id = ticket.value AND substr(n.path, 1, 6) = '/task/'
UNION
SELECT p.path FROM json_each(?2) phase
  LEFT JOIN workflow_phases p ON p.id = phase.value";

#[derive(Default, Deserialize, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct MemoryScope {
    project: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    projects: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tickets: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    phases: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    components: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    symbols: Vec<CodeSymbol>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tests: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    platforms: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    versions: Vec<String>,
}

#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CodeSymbol {
    file: String,
    name: String,
}

impl MemoryScope {
    pub(super) fn bind(&mut self, project: &str) -> Result<(), Failure> {
        if self
            .project
            .as_deref()
            .is_some_and(|owner| owner != project)
        {
            return Err(Failure::bad_request("memory must use the current project"));
        }
        self.project = Some(project.to_owned());

        type ScopeCollection<'a> = (&'a [String], fn(&str) -> bool);
        let collections: [ScopeCollection<'_>; 9] = [
            (&self.projects, canonical_id),
            (&self.tickets, canonical_id),
            (&self.phases, canonical_id),
            (&self.capabilities, valid_capability),
            (&self.components, valid_label),
            (&self.files, repo_file),
            (&self.tests, valid_label),
            (&self.platforms, valid_label),
            (&self.versions, valid_label),
        ];
        let items = self.symbols.len()
            + collections
                .iter()
                .map(|(items, _)| items.len())
                .sum::<usize>();
        if items > MAX_SCOPE_ITEMS || self.tickets.len() + self.phases.len() > MAX_ANCHORS {
            return Err(Failure::bad_request("memory scope exceeds limits"));
        }
        for (values, valid) in collections {
            if !distinct(values)
                || values
                    .iter()
                    .any(|value| !valid(value) || !credential_free(value))
            {
                return Err(Failure::bad_request("invalid memory scope"));
            }
        }
        if !distinct(&self.symbols)
            || self.symbols.iter().any(|symbol| {
                !repo_file(&symbol.file)
                    || !credential_free(&symbol.file)
                    || !valid_label(&symbol.name)
                    || symbol.name.chars().any(char::is_whitespace)
                    || !credential_free(&symbol.name)
            })
        {
            return Err(Failure::bad_request("invalid memory symbol"));
        }
        Ok(())
    }

    pub(super) fn applies_to(&self, context: &Self) -> bool {
        fn compatible<T: PartialEq>(applicability: &[T], requested: &[T]) -> bool {
            applicability.is_empty()
                || requested.is_empty()
                || applicability.iter().any(|item| requested.contains(item))
        }

        compatible(&self.projects, &context.projects)
            && compatible(&self.tickets, &context.tickets)
            && compatible(&self.phases, &context.phases)
            && compatible(&self.capabilities, &context.capabilities)
            && compatible(&self.components, &context.components)
            && compatible(&self.files, &context.files)
            && compatible(&self.symbols, &context.symbols)
            && compatible(&self.tests, &context.tests)
            && compatible(&self.platforms, &context.platforms)
            && compatible(&self.versions, &context.versions)
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Confidence {
    Observation,
    Hypothesis,
    Verification,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum MemoryLifetime {
    #[serde(alias = "project_ttl")]
    Ttl {
        seconds: i64,
    },
    Absolute {
        expires_at: i64,
    },
    Session {
        ticket: String,
        generation: String,
    },
    Ticket {
        ticket: String,
    },
    Phase {
        phase: String,
    },
    WorkflowRun {
        ticket: String,
        enrollment: String,
    },
    Version {
        track: String,
        version: String,
    },
    Revision {
        ticket: String,
        revision: i64,
    },
    Permanent {},
}

impl Default for MemoryLifetime {
    fn default() -> Self {
        Self::Ttl {
            seconds: DEFAULT_TTL,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Criticality {
    Critical,
    High,
    #[default]
    Medium,
    Low,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    #[serde(default)]
    scope: MemoryScope,
    body: String,
    confidence: Confidence,
    criticality: Option<Criticality>,
    new_for: Option<i64>,
    #[serde(default)]
    evidence: Vec<String>,
    #[serde(default)]
    lifetime: MemoryLifetime,
}

impl Draft {
    fn redact(&mut self) -> Result<(), Failure> {
        if self
            .new_for
            .is_some_and(|seconds| !(1..=MAX_NEW).contains(&seconds))
        {
            return Err(Failure::bad_request(
                "memory new_for must be 1 through 86400 seconds",
            ));
        }
        if self.body.len() > MAX_BODY_BYTES {
            return Err(Failure::new(413, "memory body too large"));
        }
        if self.body.trim().is_empty()
            || self
                .body
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\t' | '\n'))
            || self.evidence.len() > MAX_EVIDENCE
            || self.evidence.iter().any(|value| !valid_label(value))
        {
            return Err(Failure::bad_request("invalid memory body or evidence"));
        }
        self.body = redact_credentials(&self.body);
        if self.body.len() > MAX_BODY_BYTES {
            return Err(Failure::new(413, "memory body too large"));
        }
        for item in &mut self.evidence {
            *item = redact_credentials(item);
        }
        if self.confidence == Confidence::Verification
            && self.evidence.iter().all(|item| item == "[REDACTED]")
        {
            return Err(Failure::bad_request(
                "memory verification requires evidence",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Published,
    Suggested,
    Rejected,
}

#[derive(Deserialize)]
struct MemoryRow {
    id: String,
    scope: String,
    body: String,
    confidence: Confidence,
    evidence: String,
    lifetime: String,
    author: String,
    created_at: i64,
    expires_at: Option<i64>,
    disposition: Disposition,
    reviewer: Option<String>,
    reviewed_at: Option<i64>,
    lifecycle_sequence: i64,
    challenged: i64,
    binding_epoch: i64,
    criticality: Criticality,
    published_at: Option<i64>,
    meaningful_revision: i64,
    meaningful_at: Option<i64>,
    new_for: Option<i64>,
    new_until: Option<i64>,
    origin_session: Option<String>,
    revision_session: Option<String>,
    last_change_session: Option<String>,
    review_session: Option<String>,
}

impl MemoryRow {
    fn scope(&self) -> Result<MemoryScope, Failure> {
        serde_json::from_str(&self.scope).map_err(|_| Failure::internal())
    }

    fn lifetime(&self) -> Result<MemoryLifetime, Failure> {
        serde_json::from_str(&self.lifetime).map_err(|_| Failure::internal())
    }

    fn response(&self, now: i64) -> Result<Value, Failure> {
        let scope: Value = serde_json::from_str(&self.scope).map_err(|_| Failure::internal())?;
        let evidence: Value =
            serde_json::from_str(&self.evidence).map_err(|_| Failure::internal())?;
        let mut value = json!({
            "format": "memory-v1", "id": self.id, "scope": scope, "body": self.body,
            "confidence": self.confidence, "evidence": evidence, "lifetime": self.lifetime()?,
            "author": self.author, "created_at": self.created_at, "expires_at": self.expires_at,
            "disposition": self.disposition,
            "criticality": self.criticality, "published_at": self.published_at,
            "meaningful_revision": self.meaningful_revision, "meaningful_at": self.meaningful_at,
            "new_for": self.new_for, "new_until": self.new_until, "new": self.new_until.is_some_and(|until| now < until),
            "origin_session": self.origin_session, "revision_session": self.revision_session,
            "last_change_session": self.last_change_session,
        });
        if let Some(actor) = &self.reviewer {
            value["review"] = json!({"actor": actor, "time": self.reviewed_at, "origin_session": self.review_session});
        }
        if self.lifecycle_sequence > 0 {
            value["lifecycle"] = json!({
                "sequence": self.lifecycle_sequence, "challenged": self.challenged == 1,
            });
        }
        Ok(value)
    }
}

impl Operation<'_> {
    pub(super) fn memory_permissions(&self) -> Result<Value, Failure> {
        let mut scope: MemoryScope = self.parse()?;
        scope.bind(self.project)?;
        let paths = self
            .readable_memory_paths(&scope)?
            .ok_or_else(memory_not_found)?;
        let administrator = match self.require_project_administrator() {
            Ok(()) => true,
            Err(error) if error.status == 403 => false,
            Err(error) => return Err(error),
        };
        Ok(json!({
            "read": true,
            "write": self.has_memory_action(&paths, WRITE)?,
            "suggest": self.has_memory_action(&paths, SUGGEST)?,
            "approve": self.has_memory_action(&paths, APPROVE)?,
            "administrator": administrator,
        }))
    }

    pub(crate) fn parse_memory_session<T: serde::de::DeserializeOwned>(
        &self,
    ) -> Result<(T, Option<String>), Failure> {
        let mut value = if self.req.body.is_empty() {
            json!({})
        } else {
            self.parse()?
        };
        let proof = value
            .as_object_mut()
            .ok_or_else(|| Failure::bad_request("invalid memory mutation"))?
            .remove("origin_proof");
        let session = if let Some(proof) = proof {
            let invalid = || Failure::bad_request("invalid memory session proof");
            let proof = proof.as_str().ok_or_else(invalid)?;
            let (url, payload) = tixology_identity::memory_session::statement(
                self.project,
                &self.req.route,
                &self.req.principal,
                &value,
            );
            let evidence =
                tixology_identity::verify(proof, &url, &self.req.method, &payload, self.req.now)
                    .map_err(|_| invalid())?;
            if evidence.principal == self.req.principal {
                return Err(invalid());
            }
            Some(evidence.principal)
        } else {
            None
        };
        let body = serde_json::from_value(value)
            .map_err(|_| Failure::bad_request("invalid memory mutation"))?;
        Ok((body, session))
    }

    pub(super) fn store_memory(&self, id: &str, suggestion: bool) -> Result<Value, Failure> {
        validate_id(id)?;
        if !credential_free(id) {
            return Err(Failure::bad_request("invalid memory ID"));
        }
        let (mut input, session): (Draft, _) = self.parse_memory_session()?;
        self.insert_memory(id, &mut input, suggestion, session.as_deref())?;
        self.active_memory(id)?
            .ok_or_else(Failure::internal)?
            .response(self.req.now)
    }

    fn insert_memory(
        &self,
        id: &str,
        input: &mut Draft,
        suggestion: bool,
        session: Option<&str>,
    ) -> Result<(), Failure> {
        input.scope.bind(self.project)?;
        let paths = self
            .readable_memory_paths(&input.scope)?
            .ok_or_else(memory_not_found)?;
        let action = if suggestion { SUGGEST } else { WRITE };
        self.require_memory_action(&paths, action)?;
        let (expires_at, binding_epoch) = input.lifetime.prepare(self, &input.scope)?;
        input.redact()?;
        let disposition = if suggestion {
            Disposition::Suggested
        } else {
            Disposition::Published
        };
        let inserted = self.query(
            "INSERT INTO knowledge_memory
                 (id, scope, body, confidence, evidence, lifetime, author, event_id, created_at, expires_at, disposition, binding_epoch,
                  criticality, published_at, meaningful_revision, meaningful_at, new_for, new_until,
                  origin_session, revision_session, last_change_session)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                     ?13, CASE WHEN ?11='published' THEN ?9 END, (?11='published'),
                     CASE WHEN ?11='published' THEN ?9 END, ?14,
                     CASE WHEN ?11='published' AND ?14 IS NOT NULL THEN MIN(?9+?14, COALESCE(?10, ?9+?14)) END,
                     ?15, CASE WHEN ?11='published' THEN ?15 END, ?15)
             ON CONFLICT(id) DO NOTHING RETURNING id",
            &[
                json!(id), json!(json!(input.scope).to_string()), json!(input.body), json!(input.confidence),
                json!(json!(input.evidence).to_string()), json!(json!(input.lifetime).to_string()),
                json!(self.req.principal), json!(self.req.event_id), json!(self.req.now), json!(expires_at),
                json!(disposition), json!(binding_epoch), json!(input.criticality.unwrap_or_default()), json!(input.new_for), json!(session),
            ],
        )?;
        if inserted.is_empty() {
            return Err(if self.memory_id_readable(id)? {
                Failure::new(409, "memory ID already recorded")
            } else {
                memory_not_found()
            });
        }
        Ok(())
    }

    pub(super) fn read_memory(&self, id: &str) -> Result<Value, Failure> {
        validate_id(id)?;
        self.authorized_memory(id)?.ok_or_else(memory_not_found)
    }

    /// Return the evidence only if the record is published, live and readable
    /// under the current project and every authorization anchor.
    pub(super) fn authorized_memory(&self, id: &str) -> Result<Option<Value>, Failure> {
        let Some(row) = self.active_memory(id)? else {
            return Ok(None);
        };
        if row.disposition != Disposition::Published
            || self.readable_memory_paths(&row.scope()?)?.is_none()
        {
            return Ok(None);
        }
        row.response(self.req.now).map(Some)
    }

    pub(super) fn memory_search_applicable(
        &self,
        id: &str,
        context: &MemoryScope,
        branch: Option<&str>,
        read_branches: &[String],
    ) -> Result<bool, Failure> {
        let Some(row) = self.active_memory(id)? else {
            return Ok(false);
        };
        let scope = row.scope()?;
        if row.disposition != Disposition::Published || !scope.applies_to(context) {
            return Ok(false);
        }
        let Some(paths) = self.memory_paths(&scope)? else {
            return Ok(false);
        };
        Ok(paths
            .iter()
            .all(|path| read_branches.iter().any(|grant| path.starts_with(grant)))
            && branch.is_none_or(|branch| paths.iter().any(|path| path.starts_with(branch))))
    }

    pub(super) fn read_memory_suggestion(&self, id: &str) -> Result<Value, Failure> {
        let (row, paths) = self.memory_suggestion(id)?;
        if !self.can_read_memory_suggestion(&row, &paths)? {
            return Err(memory_not_found());
        }
        row.response(self.req.now)
    }

    pub(super) fn review_memory(&self, id: &str, approved: bool) -> Result<Value, Failure> {
        let (body, session): (serde_json::Map<String, Value>, _) = self.parse_memory_session()?;
        if !body.is_empty() {
            return Err(Failure::bad_request("invalid memory review body"));
        }
        let (row, paths) = self.memory_suggestion(id)?;
        self.require_memory_action(&paths, APPROVE)?;
        if row.author == self.req.principal {
            return Err(Failure::forbidden());
        }
        if approved && matches!(row.lifetime()?, MemoryLifetime::Permanent {}) {
            self.require_project_administrator()?;
        }
        let disposition = if approved {
            Disposition::Published
        } else {
            Disposition::Rejected
        };
        let changed = self.query(
            "UPDATE knowledge_memory SET disposition = ?2, reviewer = ?3, review_event = ?4, reviewed_at = ?5,
                 published_at = CASE WHEN ?2='published' THEN ?5 END,
                 meaningful_at = CASE WHEN ?2='published' THEN ?5 END,
                 meaningful_revision = (?2='published'),
                 new_until = CASE WHEN ?2='published' AND new_for IS NOT NULL
                                  THEN MIN(?5+new_for, COALESCE(expires_at, ?5+new_for)) END,
                 revision_session = CASE WHEN ?2='published' THEN ?6 END, last_change_session = ?6, review_session = ?6
             WHERE id = ?1 AND disposition = 'suggested' RETURNING id",
            &[json!(id), json!(disposition), json!(self.req.principal), json!(self.req.event_id), json!(self.req.now), json!(session)],
        )?;
        if changed.is_empty() {
            return Err(Failure::new(409, "memory suggestion already reviewed"));
        }
        self.active_memory(id)?
            .ok_or_else(Failure::internal)?
            .response(self.req.now)
    }

    fn memory_suggestion(&self, id: &str) -> Result<(MemoryRow, BTreeSet<String>), Failure> {
        validate_id(id)?;
        let row = self
            .active_memory(id)?
            .filter(|row| row.disposition != Disposition::Published || row.reviewer.is_some())
            .ok_or_else(memory_not_found)?;
        let paths = self
            .readable_memory_paths(&row.scope()?)?
            .ok_or_else(memory_not_found)?;
        Ok((row, paths))
    }

    fn memory_id_readable(&self, id: &str) -> Result<bool, Failure> {
        let Some(row) = self.active_memory(id)? else {
            return Ok(false);
        };
        let Some(paths) = self.readable_memory_paths(&row.scope()?)? else {
            return Ok(false);
        };
        Ok(row.disposition == Disposition::Published
            || self.can_read_memory_suggestion(&row, &paths)?)
    }

    fn can_read_memory_suggestion(
        &self,
        row: &MemoryRow,
        paths: &BTreeSet<String>,
    ) -> Result<bool, Failure> {
        Ok(row.author == self.req.principal || self.has_memory_action(paths, APPROVE)?)
    }

    fn active_memory(&self, id: &str) -> Result<Option<MemoryRow>, Failure> {
        let row: Option<MemoryRow> = self
            .query(ACTIVE_RECORD, &[json!(id), json!(self.req.now)])?
            .pop()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| Failure::internal())?;
        let Some(row) = row else {
            return Ok(None);
        };
        let binding = row.lifetime()?.binding(self.db, self.req.now)?;
        Ok((binding == Some(row.binding_epoch)).then_some(row))
    }

    fn readable_memory_paths(
        &self,
        scope: &MemoryScope,
    ) -> Result<Option<BTreeSet<String>>, Failure> {
        let Some(paths) = self.memory_paths(scope)? else {
            return Ok(None);
        };
        Ok(self.has_memory_action(&paths, READ)?.then_some(paths))
    }

    fn memory_paths(&self, scope: &MemoryScope) -> Result<Option<BTreeSet<String>>, Failure> {
        if scope.project.as_deref() != Some(self.project) {
            return Ok(None);
        }
        let paths = if scope.tickets.is_empty() && scope.phases.is_empty() {
            BTreeSet::from(["/task/".to_owned()])
        } else {
            let rows = self.query(
                MEMORY_PATHS,
                &[
                    json!(json!(scope.tickets).to_string()),
                    json!(json!(scope.phases).to_string()),
                ],
            )?;
            let Some(paths) = rows
                .iter()
                .map(|row| row["path"].as_str().map(str::to_owned))
                .collect()
            else {
                return Ok(None);
            };
            paths
        };
        Ok(Some(paths))
    }

    fn has_memory_action(&self, paths: &BTreeSet<String>, action: u8) -> Result<bool, Failure> {
        for path in paths {
            if !self.permitted("task", path, action)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn require_memory_action(&self, paths: &BTreeSet<String>, action: u8) -> Result<(), Failure> {
        self.has_memory_action(paths, action)?
            .then_some(())
            .ok_or_else(Failure::forbidden)
    }
}

fn distinct<T: Ord>(items: &[T]) -> bool {
    items.iter().collect::<BTreeSet<_>>().len() == items.len()
}

fn canonical_id(value: &str) -> bool {
    tixology::validate_id(value).is_ok()
}

fn repo_file(path: &str) -> bool {
    valid_repo_path(path, false)
}

fn credential_free(value: &str) -> bool {
    redact_credentials(value) == value
}

fn memory_not_found() -> Failure {
    Failure::new(404, "memory not found")
}

#[cfg(test)]
mod criticality_tests;
