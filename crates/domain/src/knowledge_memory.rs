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
const MAX_TTL: i64 = 365 * 86_400;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_SCOPE_ITEMS: usize = 64;
const MAX_ANCHORS: usize = 16;
const MAX_EVIDENCE: usize = 32;
const MAX_BODY_BYTES: usize = 8192;
pub(super) const MAX_MEMORY_INPUT_BYTES: usize = 16_384;

mod lifecycle;
pub use lifecycle::{MEMORY_LIFECYCLE_SCHEMA_VERSION, next_memory_deadline, reap_memory};

const ACTIVE_RECORD: &str = "
SELECT id, scope, body, confidence, evidence, lifetime, author, created_at, expires_at,
       disposition, reviewer, reviewed_at, lifecycle_sequence, challenged, binding_epoch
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    #[serde(default)]
    scope: MemoryScope,
    body: String,
    confidence: Confidence,
    #[serde(default)]
    evidence: Vec<String>,
    #[serde(default)]
    lifetime: MemoryLifetime,
}

impl Draft {
    fn redact(&mut self) -> Result<(), Failure> {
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
}

impl MemoryRow {
    fn scope(&self) -> Result<MemoryScope, Failure> {
        serde_json::from_str(&self.scope).map_err(|_| Failure::internal())
    }

    fn lifetime(&self) -> Result<MemoryLifetime, Failure> {
        serde_json::from_str(&self.lifetime).map_err(|_| Failure::internal())
    }

    fn response(&self) -> Result<Value, Failure> {
        let scope: Value = serde_json::from_str(&self.scope).map_err(|_| Failure::internal())?;
        let evidence: Value =
            serde_json::from_str(&self.evidence).map_err(|_| Failure::internal())?;
        let mut value = json!({
            "format": "memory-v1", "id": self.id, "scope": scope, "body": self.body,
            "confidence": self.confidence, "evidence": evidence, "lifetime": self.lifetime()?,
            "author": self.author, "created_at": self.created_at, "expires_at": self.expires_at,
            "disposition": self.disposition,
        });
        if let Some(actor) = &self.reviewer {
            value["review"] = json!({"actor": actor, "time": self.reviewed_at});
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

    pub(super) fn store_memory(&self, id: &str, suggestion: bool) -> Result<Value, Failure> {
        validate_id(id)?;
        if !credential_free(id) {
            return Err(Failure::bad_request("invalid memory ID"));
        }
        let mut input: Draft = self
            .parse()
            .map_err(|_| Failure::bad_request("invalid memory body"))?;
        self.insert_memory(id, &mut input, suggestion)?;
        self.active_memory(id)?
            .ok_or_else(Failure::internal)?
            .response()
    }

    fn insert_memory(&self, id: &str, input: &mut Draft, suggestion: bool) -> Result<(), Failure> {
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
                 (id, scope, body, confidence, evidence, lifetime, author, event_id, created_at, expires_at, disposition, binding_epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO NOTHING RETURNING id",
            &[
                json!(id), json!(json!(input.scope).to_string()), json!(input.body), json!(input.confidence),
                json!(json!(input.evidence).to_string()), json!(json!(input.lifetime).to_string()),
                json!(self.req.principal), json!(self.req.event_id), json!(self.req.now), json!(expires_at),
                json!(disposition), json!(binding_epoch),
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
        row.response().map(Some)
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
        row.response()
    }

    pub(super) fn review_memory(&self, id: &str, approved: bool) -> Result<Value, Failure> {
        self.parse_empty()
            .map_err(|_| Failure::bad_request("invalid memory review body"))?;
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
            "UPDATE knowledge_memory SET disposition = ?2, reviewer = ?3, review_event = ?4, reviewed_at = ?5
             WHERE id = ?1 AND disposition = 'suggested' RETURNING id",
            &[json!(id), json!(disposition), json!(self.req.principal), json!(self.req.event_id), json!(self.req.now)],
        )?;
        if changed.is_empty() {
            return Err(Failure::new(409, "memory suggestion already reviewed"));
        }
        self.active_memory(id)?
            .ok_or_else(Failure::internal)?
            .response()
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
