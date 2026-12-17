use std::collections::{BTreeMap, BTreeSet};

use oxrdf::NamedNode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{ACTIONS, READ},
    forest::{not_found, tree},
    ticket_fields::{self, Field},
    validate_id,
};

const RULES_PATH: &str = "/spec/rules/";
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_PATH_BYTES: usize = 1024;
const MAX_AFFECTED_ITEMS: usize = 256;
const MAX_REQUIREMENTS: usize = 32;
const MAX_RULES: usize = 256;
const MAX_CANDIDATES: usize = 2048;
const CANDIDATE_PAGE: usize = 64;
const MAX_RESULT_BYTES: usize = 256 * 1024;

// Select the highest effective revision before filtering expiry, revocation,
// and applicability so that newer revisions cannot revive an older rule.
const RULE_CANDIDATES: &str = "
SELECT edge.id, edge.revision, edge.policy ->> '$.selector.file' AS file,
       edge.policy ->> '$.selector.path_pattern' AS pattern
FROM knowledge_policy_revisions edge
WHERE edge.id > ?7 AND edge.effective_at <= ?1
  AND (?10 = 0 OR (?10 = 1 AND edge.policy -> '$.lifecycle' IS NOT NULL)
       OR (?10 = 2 AND edge.policy ->> '$.lifecycle.block_duplicate_submission' = 1))
  AND edge.policy IS NOT NULL AND (edge.expires_at IS NULL OR edge.expires_at > ?1)
  AND (edge.policy ->> '$.selector.ticket' IS NULL OR edge.policy ->> '$.selector.ticket' = ?2)
  AND (edge.policy ->> '$.selector.phase' IS NULL OR edge.policy ->> '$.selector.phase' IN (SELECT value FROM json_each(?3)))
  AND (edge.policy ->> '$.selector.capability' IS NULL OR edge.policy ->> '$.selector.capability' IN (SELECT value FROM json_each(?4)))
  AND (edge.policy ->> '$.selector.component' IS NULL OR edge.policy ->> '$.selector.component' IN (SELECT value FROM json_each(?5)))
  AND (?9 OR edge.policy ->> '$.selector.file' IS NULL OR edge.policy ->> '$.selector.file' IN (SELECT value FROM json_each(?6)))
  AND NOT EXISTS (
      SELECT 1 FROM knowledge_policy_revisions newer
      WHERE newer.id = edge.id AND newer.revision > edge.revision AND newer.effective_at <= ?1
  )
ORDER BY edge.id LIMIT ?8";

const MATCHED_RULES: &str = "
SELECT edge.id, edge.revision, edge.effective_at, edge.expires_at, edge.policy, edge.actor, edge.event_id
FROM json_each(?1) selected JOIN knowledge_policy_revisions edge
  ON edge.id = selected.value ->> '$[0]' AND edge.revision = selected.value ->> '$[1]'
ORDER BY edge.id";

#[repr(i64)]
enum RuleSelection {
    All = 0,
    Lifecycle = 1,
    DuplicateEnforcement = 2,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Selector {
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_pattern: Option<String>,
}

impl Selector {
    fn validate(&self, project: &str) -> Result<(), Failure> {
        if self.project.is_none()
            && self.phase.is_none()
            && self.ticket.is_none()
            && self.capability.is_none()
            && self.component.is_none()
            && self.file.is_none()
            && self.path_pattern.is_none()
        {
            return Err(bad_policy("provide at least one policy selector"));
        }
        if self
            .project
            .as_deref()
            .is_some_and(|value| value != project)
        {
            return Err(bad_policy("policy selector must use the current project"));
        }
        for id in [self.phase.as_deref(), self.ticket.as_deref()]
            .into_iter()
            .flatten()
        {
            validate_id(id)?;
        }
        if self
            .capability
            .as_deref()
            .is_some_and(|value| !valid_capability(value))
        {
            return Err(bad_policy(
                "policy capability selector must be an absolute IRI",
            ));
        }
        if self
            .component
            .as_deref()
            .is_some_and(|value| !valid_label(value))
        {
            return Err(bad_policy("invalid policy component selector"));
        }
        if self
            .file
            .as_deref()
            .is_some_and(|file| !valid_repo_path(file, false))
        {
            return Err(bad_policy(
                "policy file selector must use a repository-relative path",
            ));
        }
        if self
            .path_pattern
            .as_deref()
            .is_some_and(|pattern| !valid_repo_path(pattern, true))
        {
            return Err(bad_policy("invalid policy path pattern"));
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Obligation {
    Permission { action: String, path: String },
    FollowUpTicket { ticket: String },
    PairedFileEdit { file: String },
    Test { test: String },
    Approval { approval: String },
    Migration { migration: String },
}

impl Obligation {
    fn validate(&self) -> Result<(), Failure> {
        let valid = match self {
            Self::Permission { action, path } => {
                permission_bit(action).is_some() && tixology::validate_path(path).is_ok()
            }
            Self::FollowUpTicket { ticket } => tixology::validate_id(ticket).is_ok(),
            Self::PairedFileEdit { file } => valid_repo_path(file, false),
            Self::Test { test } => valid_label(test),
            Self::Approval { approval } => valid_label(approval),
            Self::Migration { migration } => valid_label(migration),
        };
        valid
            .then_some(())
            .ok_or_else(|| bad_policy("invalid policy requirement"))
    }
}

#[derive(Clone, Copy, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Effect {
    #[default]
    Require,
    Forbid,
}

#[derive(Deserialize, Serialize)]
struct Requirement {
    #[serde(flatten)]
    obligation: Obligation,
    #[serde(default)]
    effect: Effect,
}

#[derive(Deserialize, Serialize)]
struct Policy {
    selector: Selector,
    requirements: Vec<Requirement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifecycle: Option<Lifecycle>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Promote {
    expected_revision: i64,
    effective_at: Option<i64>,
    expires_at: Option<i64>,
    selector: Selector,
    #[serde(default)]
    requirements: Vec<Requirement>,
    lifecycle: Option<Lifecycle>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Lifecycle {
    admission_fields: BTreeSet<String>,
    require_solvability: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    block_duplicate_submission: bool,
    prerequisite_tickets: BTreeSet<String>,
    required_skills: BTreeSet<String>,
    qualified_principals: BTreeMap<String, BTreeSet<String>>,
    review_criteria: BTreeSet<String>,
    completion_outcomes: Option<BTreeSet<String>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewEvidence {
    policy: String,
    criteria: BTreeMap<String, String>,
}

struct LifecyclePolicy {
    fingerprint: String,
    task: Value,
    rules: Vec<Lifecycle>,
}

impl Lifecycle {
    fn validate(&self) -> Result<(), Failure> {
        let labels = [
            &self.admission_fields,
            &self.required_skills,
            &self.review_criteria,
        ];
        if labels
            .iter()
            .any(|set| set.len() > MAX_REQUIREMENTS || set.iter().any(|value| !valid_label(value)))
            || self.prerequisite_tickets.len() > MAX_REQUIREMENTS
            || self
                .prerequisite_tickets
                .iter()
                .any(|id| tixology::validate_id(id).is_err())
            || self.qualified_principals.iter().any(|(skill, principals)| {
                !self.required_skills.contains(skill)
                    || principals.len() > MAX_REQUIREMENTS
                    || principals
                        .iter()
                        .any(|principal| crate::authority::validate_principal(principal).is_err())
            })
            || self.completion_outcomes.as_ref().is_some_and(|outcomes| {
                outcomes.is_empty()
                    || outcomes.iter().any(|value| {
                        !matches!(
                            value.as_str(),
                            "fixed" | "duplicate" | "obsolete" | "rejected" | "superseded"
                        )
                    })
            })
        {
            return Err(bad_policy("invalid lifecycle requirements"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    expected_revision: i64,
}

#[derive(Default)]
struct Affected {
    files: BTreeSet<String>,
    components: BTreeSet<String>,
    capabilities: BTreeSet<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PathAccess {
    Read,
    Edit,
    Test,
}

impl PathAccess {
    fn applies(self, requirement: &Requirement) -> bool {
        match (&requirement.obligation, self) {
            (_, Self::Edit) => true,
            (Obligation::Permission { action, .. }, Self::Read) => action == "read",
            (Obligation::Permission { action, .. }, Self::Test) => {
                matches!(action.as_str(), "read" | "write")
            }
            _ => false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathCheck {
    generation: Value,
    revision: i64,
    event_id: Option<String>,
    paths: Vec<String>,
    access: PathAccess,
    unknown: bool,
    #[serde(default)]
    include_declared_revision_paths: bool,
}

impl Affected {
    fn from_ticket(task: &Value) -> Result<Self, Failure> {
        let mut affected = Self::default();
        let document = &task["document"];
        let declared = document.get("affected").unwrap_or(&Value::Null);
        if !declared.is_null() && !declared.is_object() {
            return Err(Failure::new(409, "invalid ticket affected metadata"));
        }
        for key in ["files", "paths"] {
            collect_affected(declared.get(key), &mut affected.files, |value| {
                let path = normalize_relative(value);
                valid_repo_path(path, false).then_some(path)
            })?;
        }
        if let Some(Field::Items(files)) = ticket_fields::read(document, "files") {
            for file in files {
                let path = normalize_relative(file);
                if valid_repo_path(path, false) {
                    insert_affected(&mut affected.files, path)?;
                }
            }
        }
        collect_affected(
            declared.get("components"),
            &mut affected.components,
            |value| valid_label(value).then_some(value),
        )?;
        collect_affected(
            declared.get("capabilities"),
            &mut affected.capabilities,
            |value| valid_capability(value).then_some(value),
        )?;
        collect_named_paths(&task["title"], &mut affected.files)?;
        if let Some(fields) = document.as_object() {
            for (key, value) in fields {
                if key != "affected" {
                    collect_named_paths(value, &mut affected.files)?;
                }
            }
        } else {
            collect_named_paths(document, &mut affected.files)?;
        }
        Ok(affected)
    }
}

impl Operation<'_> {
    pub(super) fn promote_policy(&self, id: &str) -> Result<Value, Failure> {
        validate_rule_id(id)?;
        self.require_mutation(RULES_PATH)?;
        let input: Promote = self.parse()?;
        input.selector.validate(self.project)?;
        if input.requirements.len() > MAX_REQUIREMENTS
            || (input.requirements.is_empty() && input.lifecycle.is_none())
        {
            return Err(bad_policy("invalid policy requirement count"));
        }
        for requirement in &input.requirements {
            requirement.obligation.validate()?;
        }
        if let Some(policy) = &input.lifecycle {
            policy.validate()?;
        }
        let effective_at = input.effective_at.unwrap_or(self.req.now);
        if !(self.req.now..=MAX_SAFE_INTEGER).contains(&effective_at)
            || input
                .expires_at
                .is_some_and(|expiry| expiry <= effective_at || expiry > MAX_SAFE_INTEGER)
        {
            return Err(bad_policy("invalid policy effective or expiry time"));
        }
        self.record_policy_revision(
            id,
            input.expected_revision,
            effective_at,
            input.expires_at,
            Some(Policy {
                selector: input.selector,
                requirements: input.requirements,
                lifecycle: input.lifecycle,
            }),
        )
    }

    pub(super) fn revoke_policy(&self, id: &str) -> Result<Value, Failure> {
        validate_rule_id(id)?;
        self.require_mutation(RULES_PATH)?;
        let input: Revoke = self.parse()?;
        self.record_policy_revision(id, input.expected_revision, self.req.now, None, None)
    }

    fn record_policy_revision(
        &self,
        id: &str,
        expected: i64,
        effective_at: i64,
        expires_at: Option<i64>,
        policy: Option<Policy>,
    ) -> Result<Value, Failure> {
        if !(0..MAX_SAFE_INTEGER).contains(&expected) {
            return Err(bad_policy("invalid expected policy revision"));
        }
        let content = policy
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| Failure::internal())?;
        let inserted = self.query(
            "INSERT INTO knowledge_policy_revisions
                 (id, revision, effective_at, expires_at, policy, actor, event_id, recorded_at)
             SELECT ?1, ?2 + 1, ?3, ?4, ?5, ?6, ?7, ?8
             WHERE coalesce((SELECT max(revision) FROM knowledge_policy_revisions WHERE id = ?1), 0) = ?2
               AND (?5 IS NOT NULL OR EXISTS (
                   SELECT 1 FROM knowledge_policy_revisions WHERE id = ?1 AND revision = ?2 AND policy IS NOT NULL
               ))
             RETURNING revision",
            &[json!(id), json!(expected), json!(effective_at), json!(expires_at), json!(content),
              json!(self.req.principal), json!(self.req.event_id), json!(self.req.now)],
        )?;
        if inserted.is_empty() {
            return Err(Failure::new(
                409,
                "policy revision changed or is not revocable",
            ));
        }
        Ok(
            json!({"format":"policy-v1", "id":id, "revision":expected+1, "effective_at":effective_at,
            "expires_at":expires_at, "authority":"signed-project", "actor":self.req.principal,
            "event_id":self.req.event_id, "revoked":policy.is_none()}),
        )
    }

    /// Resolve current signed policy for the effective assignment, without
    /// creating or changing a lease. Claim adapters can use this in their own
    /// transaction and must stop when the returned policy is not ready.
    pub(super) fn resolve_task_policy(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let revision = self.effective_work_revision(id)?;
        let task = match revision {
            Some(revision) => self.work_revision_content(id, revision)?,
            None => node.response()?,
        };
        let mut result = self.resolve_policy(&node, revision, &task, None)?;
        if let Some(pin) = self.lifecycle_pin(id)? {
            result["admitted_policy"] = json!(pin);
        }
        Ok(result)
    }

    /// Recheck the caller's active lease and policy before an observed path operation.
    /// The body supplies extra path information, never additional authority.
    pub(super) fn check_path_policy(&self, id: &str) -> Result<Value, Failure> {
        let check: PathCheck = self.parse()?;
        if check.paths.len() > MAX_AFFECTED_ITEMS
            || check.paths.iter().any(|path| !valid_repo_path(path, false))
        {
            return Err(bad_policy("invalid path policy footprint"));
        }
        let node = self.load_node(id)?;
        if check.event_id.is_some() {
            #[cfg(feature = "workflow-role-preview")]
            {
                let lease = self.active_brief_role_lease(&node)?;
                if lease["generation"] != check.generation
                    || lease["event_id"] != json!(check.event_id)
                {
                    return Err(not_found());
                }
            }
            #[cfg(not(feature = "workflow-role-preview"))]
            return Err(not_found());
        } else {
            let lease = self.owned_context_lease(id)?;
            let status = self.get_task_status(id, false)?;
            if lease["generation"] != check.generation
                || status["status"] != "claimed"
                || status["generation"] != check.generation
                || status["claimant"] != self.req.principal
            {
                return Err(not_found());
            }
        }
        let work = self.work_state(id)?.ok_or_else(not_found)?;
        if work.effective_revision != check.revision || work.pending_revision.is_some() {
            return Err(Failure::new(
                409,
                "path policy requires the current assignment revision",
            ));
        }
        let task = self.work_revision_content(id, check.revision)?;
        self.resolve_policy(&node, Some(check.revision), &task, Some(check))
    }

    fn resolve_policy(
        &self,
        node: &crate::forest::StoredNode,
        revision: Option<i64>,
        task: &Value,
        check: Option<PathCheck>,
    ) -> Result<Value, Failure> {
        let id = &node.id;
        let mut affected = Affected::from_ticket(task)?;
        let unknown = check.as_ref().is_some_and(|input| input.unknown);
        let access = check.as_ref().map(|input| input.access);
        if let Some(check) = check {
            if !check.include_declared_revision_paths {
                affected.files.clear();
            }
            for path in check.paths {
                insert_affected(&mut affected.files, &path)?;
            }
        }
        let readable = self.read_branches()?;
        let rows = self.applicable_policies(node, &affected, unknown, false)?;
        let grants = self.effective_grants()?;
        let permitted = |path: &str, action| {
            if action == READ {
                return readable.iter().any(|branch| path.starts_with(branch));
            }
            grants
                .iter()
                .any(|grant| grant.actions & action == action && path.starts_with(&grant.branch))
        };
        let mut rules = Vec::new();
        let mut effects = BTreeMap::<Obligation, BTreeMap<Effect, Vec<Value>>>::new();
        let mut unresolved_paths = false;
        let mut bytes = 0;
        for row in rows {
            let content = row["policy"].as_str().ok_or_else(Failure::internal)?;
            let mut policy: Policy =
                serde_json::from_str(content).map_err(|_| Failure::internal())?;
            let id = row["id"].as_str().ok_or_else(Failure::internal)?;
            if let Some(access) = access {
                policy
                    .requirements
                    .retain(|requirement| access.applies(requirement));
                if policy.requirements.is_empty() {
                    continue;
                }
            }
            let rule_path = format!("{RULES_PATH}{id}/");
            if !readable.iter().any(|branch| rule_path.starts_with(branch)) {
                return Err(Failure::new(403, "applicable policy is not readable"));
            }
            if unknown {
                let file = policy.selector.file.as_deref();
                let pattern = policy.selector.path_pattern.as_deref();
                if file.is_some_and(|file| !affected.files.contains(file))
                    || !matches_path_pattern(pattern, file, &affected.files)
                {
                    unresolved_paths |= matches!(access, Some(PathAccess::Edit))
                        || policy.requirements.iter().any(|requirement| {
                            requirement.effect == Effect::Forbid
                                || matches!(&requirement.obligation, Obligation::Permission { action, path }
                                    if permission_bit(action).is_some_and(|action| !permitted(path, action)))
                        });
                    continue;
                }
            }
            let source = json!({"id":id,"revision":row["revision"]});
            bytes += content.len();
            if bytes > MAX_RESULT_BYTES {
                return Err(policy_limit());
            }
            let mut distinct = BTreeSet::new();
            for requirement in &policy.requirements {
                if distinct.insert((&requirement.obligation, requirement.effect)) {
                    effects
                        .entry(requirement.obligation.clone())
                        .or_default()
                        .entry(requirement.effect)
                        .or_default()
                        .push(source.clone());
                }
            }
            let mut rule = json!({"format":"policy-v1", "id":id, "revision":row["revision"],
                "authority":"signed-project", "actor":row["actor"], "event_id":row["event_id"],
                "effective_at":row["effective_at"], "expires_at":row["expires_at"],
                "selector":policy.selector, "requirements":policy.requirements});
            if let Some(lifecycle) = policy.lifecycle {
                rule["lifecycle"] = json!(lifecycle);
            }
            rules.push(rule);
        }
        let mut requirements = Vec::new();
        let mut conflicts = Vec::new();
        let mut missing_permissions = Vec::new();
        for (obligation, sources) in effects {
            let encoded = json!(obligation);
            if let (Some(required), Some(forbidden)) =
                (sources.get(&Effect::Require), sources.get(&Effect::Forbid))
            {
                let mut conflict = encoded.clone();
                conflict["required_by"] = json!(required);
                conflict["forbidden_by"] = json!(forbidden);
                conflicts.push(conflict);
            }
            if let Obligation::Permission { action, path } = &obligation
                && let Some(required) = sources.get(&Effect::Require)
                && !permitted(path, permission_bit(action).ok_or_else(Failure::internal)?)
            {
                let mut missing = encoded.clone();
                missing["sources"] = json!(required);
                missing_permissions.push(missing);
            }
            for (effect, sources) in sources {
                let mut requirement = encoded.clone();
                requirement["effect"] = json!(effect);
                requirement["sources"] = json!(sources);
                requirements.push(requirement);
            }
        }
        let mut result = json!({"format":"effective-policy-v1", "project":self.project, "ticket":id,
            "revision":revision, "task_version":task["version"], "paths":affected.files, "rules":rules,
            "ready":conflicts.is_empty() && missing_permissions.is_empty(),
            "requirements":requirements, "conflicts":conflicts, "missing_permissions":missing_permissions});
        if access.is_some() {
            result["format"] = json!("path-policy-v1");
            result["unresolved_paths"] = json!(unresolved_paths);
        }
        if result.to_string().len() > MAX_RESULT_BYTES {
            return Err(policy_limit());
        }
        Ok(result)
    }

    fn applicable_policies(
        &self,
        node: &crate::forest::StoredNode,
        affected: &Affected,
        unknown: bool,
        lifecycle_only: bool,
    ) -> Result<Vec<Value>, Failure> {
        let phases: Vec<_> = self.query(
            "SELECT phase.id FROM workflow_phase_members member JOIN workflow_phases phase ON phase.id = member.phase_id
             WHERE member.task_id = ?1 AND substr(?2,1,length(phase.path)) = phase.path",
            &[json!(node.id), json!(node.path)],
        )?.into_iter().map(|row| row["id"].clone()).collect();
        let matched = self.matching_rule_revisions(
            &node.id,
            &phases,
            affected,
            unknown,
            if lifecycle_only {
                RuleSelection::Lifecycle
            } else {
                RuleSelection::All
            },
        )?;
        self.query(MATCHED_RULES, &[json!(json!(matched).to_string())])
    }

    pub(super) fn duplicate_submission_blocked_by_policy(
        &self,
        node: &tixology::Node,
        document: &Value,
    ) -> Result<bool, Failure> {
        if self.query(
            "SELECT 1 FROM knowledge_policy_revisions edge
             WHERE edge.policy -> '$.lifecycle' IS NOT NULL
               AND edge.policy ->> '$.lifecycle.block_duplicate_submission' = 1
               AND edge.effective_at <= ?1 AND (edge.expires_at IS NULL OR edge.expires_at > ?1)
               AND NOT EXISTS (SELECT 1 FROM knowledge_policy_revisions newer
                   WHERE newer.id = edge.id AND newer.revision > edge.revision AND newer.effective_at <= ?1)
             LIMIT 1",
            &[json!(self.req.now)],
        )?.is_empty() {
            return Ok(false);
        }
        let affected = Affected::from_ticket(&json!({"title":node.title,"document":document}))?;
        let phases: Vec<_> = self.query(
            "SELECT id FROM workflow_phases WHERE path <= ?1 AND substr(?1,1,length(path)) = path",
            &[json!(node.path)],
        )?.into_iter().map(|row| row["id"].clone()).collect();
        Ok(!self
            .matching_rule_revisions(
                &node.id,
                &phases,
                &affected,
                false,
                RuleSelection::DuplicateEnforcement,
            )?
            .is_empty())
    }

    pub(super) fn lifecycle_configured(&self) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 FROM knowledge_policy_revisions WHERE policy -> '$.lifecycle' IS NOT NULL
             AND effective_at <= ?1 LIMIT 1",
                &[json!(self.req.now)],
            )?
            .is_empty())
    }

    fn lifecycle_policy(&self, id: &str) -> Result<Option<LifecyclePolicy>, Failure> {
        if !self.lifecycle_configured()? {
            return Ok(None);
        }
        let node = self.load_node(id)?;
        let task = match self.effective_work_revision(id)? {
            Some(revision) => self.work_revision_content(id, revision)?,
            None => node.response()?,
        };
        let rows = self.applicable_policies(&node, &Affected::from_ticket(&task)?, false, true)?;
        let mut sources = Vec::new();
        let mut rules = Vec::new();
        for row in rows {
            let content = row["policy"].as_str().ok_or_else(Failure::internal)?;
            let policy: Policy = serde_json::from_str(content).map_err(|_| Failure::internal())?;
            if let Some(lifecycle) = policy.lifecycle {
                sources.push(json!([row["id"], row["revision"]]));
                rules.push(lifecycle);
            }
        }
        Ok((!rules.is_empty()).then(|| LifecyclePolicy {
            fingerprint: format!("{:x}", Sha256::digest(json!(sources).to_string())),
            rules,
            task,
        }))
    }

    fn admission_findings(
        &self,
        policy: &LifecyclePolicy,
        solvable: impl FnOnce() -> Result<bool, Failure>,
    ) -> Result<BTreeSet<String>, Failure> {
        let mut findings = missing_admission_fields(policy);
        if policy.rules.iter().any(|rule| rule.require_solvability) && !solvable()? {
            findings.insert("task_solvability_unconfirmed".into());
        }
        Ok(findings)
    }

    pub(super) fn lifecycle_admission_findings(
        &self,
        id: &str,
    ) -> Result<BTreeSet<String>, Failure> {
        match self.lifecycle_policy(id) {
            Ok(Some(policy)) => self.admission_findings(&policy, || {
                crate::graph_check::guard::task_admissible(self, id)
            }),
            Ok(None) => Ok(BTreeSet::new()),
            Err(failure) if matches!(failure.status, 409 | 413) => {
                Ok(BTreeSet::from(["policy_applicability_unconfirmed".into()]))
            }
            Err(failure) => Err(failure),
        }
    }

    pub(super) fn lifecycle_pin(&self, id: &str) -> Result<Option<String>, Failure> {
        self.query(
            "SELECT fingerprint FROM task_lifecycle_pins WHERE task_id = ?1",
            &[json!(id)],
        )?
        .pop()
        .map(|row| {
            row["fingerprint"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(Failure::internal)
        })
        .transpose()
    }

    pub(super) fn pin_lifecycle_admission(
        &self,
        id: &str,
        expected: Option<&str>,
    ) -> Result<Option<String>, Failure> {
        self.pin_lifecycle_admission_with(id, expected, || {
            crate::graph_check::guard::task_admissible(self, id)
        })
    }

    pub(super) fn pin_lifecycle_admission_with(
        &self,
        id: &str,
        expected: Option<&str>,
        solvable: impl FnOnce() -> Result<bool, Failure>,
    ) -> Result<Option<String>, Failure> {
        let policy = self.lifecycle_policy(id)?;
        let current = self.lifecycle_pin(id)?;
        if let Some(policy) = &policy {
            let findings = self.admission_findings(policy, solvable)?;
            if !findings.is_empty() {
                let mut failure = Failure::new(409, "task does not meet admission policy");
                failure.body["policy_findings"] = json!(findings);
                return Err(failure);
            }
        }
        let next = policy.as_ref().map(|policy| policy.fingerprint.as_str());
        if current.as_deref() != next {
            if current.as_deref() != expected {
                return Err(Failure::new(
                    409,
                    "admitted policy changed; retry acceptance with expected_policy",
                ));
            }
            if let Some(next) = next {
                self.query(
                    "INSERT INTO task_lifecycle_pins(task_id, fingerprint) VALUES (?1, ?2)
                     ON CONFLICT(task_id) DO UPDATE SET fingerprint = excluded.fingerprint",
                    &[json!(id), json!(next)],
                )?;
            } else {
                self.query(
                    "DELETE FROM task_lifecycle_pins WHERE task_id = ?1",
                    &[json!(id)],
                )?;
            }
        } else if expected.is_some() && current.as_deref() != expected {
            return Err(Failure::new(409, "admitted policy changed"));
        }
        Ok(next.map(str::to_owned))
    }

    fn admitted_lifecycle_policy(&self, id: &str) -> Result<Option<LifecyclePolicy>, Failure> {
        let policy = self.lifecycle_policy(id)?;
        let current = self.lifecycle_pin(id)?;
        if current.as_deref() != policy.as_ref().map(|value| value.fingerprint.as_str()) {
            return Err(Failure::new(
                409,
                "current lifecycle policy requires task acceptance",
            ));
        }
        Ok(policy)
    }

    pub(super) fn enforce_lifecycle_claim(&self, id: &str) -> Result<(), Failure> {
        self.enforce_lifecycle_claim_for(id, &self.req.principal)
    }

    fn enforce_lifecycle_claim_for(&self, id: &str, principal: &str) -> Result<(), Failure> {
        let Some(policy) = self.admitted_lifecycle_policy(id)? else {
            return Ok(());
        };
        if !missing_admission_fields(&policy).is_empty() {
            return Err(Failure::new(409, "task no longer meets admission policy"));
        }
        let mut prerequisites = BTreeSet::new();
        for rule in policy.rules {
            for skill in &rule.required_skills {
                if !rule
                    .qualified_principals
                    .get(skill)
                    .is_some_and(|principals| principals.contains(principal))
                {
                    return Err(Failure::new(
                        409,
                        "claimant lacks required policy qualifications",
                    ));
                }
            }
            prerequisites.extend(rule.prerequisite_tickets);
        }
        if !prerequisites.is_empty() && !self.query(
            "SELECT 1 FROM json_each(?1) required LEFT JOIN task_state state ON state.task_id = required.value
             WHERE state.completed_at IS NULL LIMIT 1",
            &[json!(json!(prerequisites).to_string())],
        )?.is_empty() {
            return Err(Failure::new(409, "execution prerequisites are incomplete"));
        }
        Ok(())
    }

    pub(super) fn lifecycle_claim_eligible(&self, id: &str) -> Result<bool, Failure> {
        self.lifecycle_claim_eligible_for(id, &self.req.principal)
    }

    pub(super) fn lifecycle_claim_eligible_for(
        &self,
        id: &str,
        principal: &str,
    ) -> Result<bool, Failure> {
        Ok(self.lifecycle_claim_rejection(id, principal)?.is_none())
    }

    pub(super) fn lifecycle_claim_rejection(
        &self,
        id: &str,
        principal: &str,
    ) -> Result<Option<Failure>, Failure> {
        match self.enforce_lifecycle_claim_for(id, principal) {
            Ok(()) => Ok(None),
            Err(failure) if failure.status == 409 => Ok(Some(failure)),
            Err(failure) => Err(failure),
        }
    }

    pub(super) fn enforce_lifecycle_outcome(&self, id: &str, outcome: &str) -> Result<(), Failure> {
        let Some(policy) = self.admitted_lifecycle_policy(id)? else {
            return Ok(());
        };
        if policy.rules.iter().any(|rule| {
            rule.completion_outcomes
                .as_ref()
                .is_some_and(|outcomes| !outcomes.contains(outcome))
        }) {
            return Err(Failure::new(
                409,
                "outcome is disallowed by lifecycle policy",
            ));
        }
        Ok(())
    }

    pub(super) fn lifecycle_review_required(&self, id: &str) -> Result<bool, Failure> {
        Ok(self.admitted_lifecycle_policy(id)?.is_some_and(|policy| {
            policy
                .rules
                .iter()
                .any(|rule| !rule.review_criteria.is_empty())
        }))
    }

    pub(super) fn record_lifecycle_review(
        &self,
        id: &str,
        binding: Value,
        evidence: Option<&ReviewEvidence>,
    ) -> Result<(), Failure> {
        let policy = self.admitted_lifecycle_policy(id)?;
        let criteria: BTreeSet<_> = policy
            .iter()
            .flat_map(|policy| &policy.rules)
            .flat_map(|rule| &rule.review_criteria)
            .collect();
        if criteria.is_empty() && evidence.is_none() {
            return Ok(());
        }
        let evidence = evidence.ok_or_else(|| {
            Failure::new(409, "review requires evidence for each policy criterion")
        })?;
        let fingerprint = &policy
            .as_ref()
            .ok_or_else(|| Failure::new(409, "no review policy is active"))?
            .fingerprint;
        if &evidence.policy != fingerprint {
            return Err(Failure::new(409, "review evidence names a stale policy"));
        }
        if evidence.criteria.keys().collect::<BTreeSet<_>>() != criteria
            || evidence
                .criteria
                .values()
                .any(|entry| entry.trim().is_empty() || entry.len() > 2048)
        {
            return Err(Failure::new(
                409,
                "review requires evidence for each policy criterion",
            ));
        }
        self.query(
            "INSERT INTO task_lifecycle_review_evidence (task_id, fingerprint, binding, criteria, reviewer, event_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[json!(id), json!(fingerprint), json!(binding.to_string()), json!(json!(evidence.criteria).to_string()),
              json!(self.req.principal), json!(self.req.event_id)],
        )?;
        Ok(())
    }

    pub(super) fn read_lifecycle_evidence(
        &self,
        id: &str,
        binding: Value,
    ) -> Result<Option<Value>, Failure> {
        let Some(receipt) = self
            .query(
                "SELECT fingerprint, criteria FROM task_lifecycle_review_evidence
             WHERE task_id = ?1 AND binding = ?2",
                &[json!(id), json!(binding.to_string())],
            )?
            .pop()
        else {
            return Ok(None);
        };
        let criteria: Value =
            serde_json::from_str(receipt["criteria"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        Ok(Some(
            json!({"policy":receipt["fingerprint"],"criteria":criteria}),
        ))
    }

    pub(super) fn require_lifecycle_review(&self, id: &str, binding: Value) -> Result<(), Failure> {
        let Some(policy) = self.admitted_lifecycle_policy(id)? else {
            return Ok(());
        };
        if policy.rules.iter().any(|rule| !rule.review_criteria.is_empty())
            && self.query(
                "SELECT 1 FROM task_lifecycle_review_evidence WHERE task_id = ?1 AND fingerprint = ?2 AND binding = ?3",
                &[json!(id), json!(policy.fingerprint), json!(binding.to_string())],
            )?.is_empty()
        {
            return Err(Failure::new(409, "current policy requires independently accepted review evidence"));
        }
        Ok(())
    }

    fn matching_rule_revisions(
        &self,
        ticket: &str,
        phases: &[Value],
        affected: &Affected,
        unknown: bool,
        selection: RuleSelection,
    ) -> Result<Vec<Value>, Failure> {
        let mut args = [
            json!(self.req.now),
            json!(ticket),
            json!(json!(phases).to_string()),
            json!(json!(affected.capabilities).to_string()),
            json!(json!(affected.components).to_string()),
            json!(json!(affected.files).to_string()),
            json!(""),
            json!(CANDIDATE_PAGE),
            json!(unknown),
            json!(selection as i64),
        ];
        let mut matched = Vec::new();
        let mut scanned = 0;
        loop {
            let limit = CANDIDATE_PAGE.min(MAX_CANDIDATES - scanned + 1);
            args[7] = json!(limit);
            let rows = self.query(RULE_CANDIDATES, &args)?;
            scanned += rows.len();
            if scanned > MAX_CANDIDATES {
                return Err(Failure::new(409, "policy candidate scan exceeds limits"));
            }
            for row in &rows {
                let rule = row["id"].as_str().ok_or_else(Failure::internal)?;
                if !unknown
                    && !matches_path_pattern(
                        row["pattern"].as_str(),
                        row["file"].as_str(),
                        &affected.files,
                    )
                {
                    continue;
                }
                if matched.len() == MAX_RULES {
                    return Err(policy_limit());
                }
                matched.push(json!([rule, row["revision"]]));
            }
            if rows.len() < limit {
                return Ok(matched);
            }
            args[6] = rows.last().ok_or_else(Failure::internal)?["id"].clone();
        }
    }
}

fn bad_policy(message: &str) -> Failure {
    Failure::bad_request(message)
}

fn validate_rule_id(id: &str) -> Result<(), Failure> {
    validate_id(id)?;
    tixology::validate_path(&format!("{RULES_PATH}{id}/"))
        .map_err(|_| bad_policy("policy ID must use a canonical rules path"))
}

fn invalid_affected() -> Failure {
    Failure::new(409, "invalid ticket affected metadata")
}

fn policy_limit() -> Failure {
    Failure::new(409, "policy resolution exceeds limits")
}

fn permission_bit(action: &str) -> Option<u8> {
    ACTIONS
        .iter()
        .find_map(|(name, bit)| (*name == action).then_some(*bit))
}

pub(super) fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PATH_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

pub(super) fn valid_capability(value: &str) -> bool {
    value.len() <= MAX_PATH_BYTES && NamedNode::new(value).is_ok()
}

pub(super) fn normalize_relative(path: &str) -> &str {
    path.strip_prefix("./").unwrap_or(path)
}

pub(super) fn valid_repo_path(path: &str, pattern: bool) -> bool {
    valid_label(path)
        && !path.contains(['\\', ':', '#', '%', '<', '>', '"', '|'])
        && (pattern || !path.contains(['*', '?']))
        && path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && (!pattern || segment == "**" || !segment.contains("**"))
        })
}

fn insert_affected(values: &mut BTreeSet<String>, value: &str) -> Result<(), Failure> {
    values.insert(value.to_owned());
    if values.len() > MAX_AFFECTED_ITEMS {
        return Err(policy_limit());
    }
    Ok(())
}

fn collect_affected(
    list: Option<&Value>,
    target: &mut BTreeSet<String>,
    validated: impl Fn(&str) -> Option<&str>,
) -> Result<(), Failure> {
    if let Some(list) = list {
        for value in list.as_array().ok_or_else(invalid_affected)? {
            let value = value
                .as_str()
                .and_then(&validated)
                .ok_or_else(invalid_affected)?;
            insert_affected(target, value)?;
        }
    }
    Ok(())
}

fn collect_named_paths(value: &Value, files: &mut BTreeSet<String>) -> Result<(), Failure> {
    match value {
        Value::Object(fields) => {
            for value in fields.values() {
                collect_named_paths(value, files)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_named_paths(value, files)?;
            }
        }
        Value::String(text) => {
            for (index, text) in text.split('`').enumerate() {
                if index % 2 == 1
                    && let Some(path) = named_path(text, true)
                {
                    insert_affected(files, path)?;
                    continue;
                }
                for word in
                    text.split(|ch: char| ch.is_whitespace() || "\"'()[]{}<>,;".contains(ch))
                {
                    if let Some(path) = named_path(word, false) {
                        insert_affected(files, path)?;
                    }
                }
            }
        }
        _ => (),
    }
    Ok(())
}

fn named_path(word: &str, quoted: bool) -> Option<&str> {
    let word = if quoted {
        word
    } else {
        word.trim_end_matches(['.', ':', '!', '?'])
    };
    let mut path = word;
    if let Some((name, location)) = word.split_once(':')
        && location
            .split(':')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        path = name;
    }
    let explicit = path.starts_with("./") || path != word || quoted;
    let path = normalize_relative(path);
    let looks_like_path = path.contains(['/', '.'])
        || (explicit && !path.chars().any(char::is_whitespace))
        || matches!(
            path,
            "Makefile"
                | "Dockerfile"
                | "Containerfile"
                | "README"
                | "LICENSE"
                | "NOTICE"
                | "CHANGELOG"
        );
    if !looks_like_path || !valid_repo_path(path, false) {
        return None;
    }
    // An ambiguous name can still identify a file when it is explicit, such
    // as `v1.2`, ./e.g, or a value in the ticket's affected file metadata.
    if !explicit && (matches!(path, "e.g" | "i.e") || looks_like_version(path)) {
        return None;
    }
    Some(path)
}

fn looks_like_version(word: &str) -> bool {
    let version = word.strip_prefix(['v', 'V']).unwrap_or(word);
    version.contains('.')
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn matches_path_pattern(
    pattern: Option<&str>,
    file: Option<&str>,
    paths: &BTreeSet<String>,
) -> bool {
    let Some(pattern) = pattern else {
        return true;
    };
    let pattern: Vec<_> = pattern.split('/').collect();
    match file {
        Some(file) => path_matches(&pattern, file),
        None => paths.iter().any(|path| path_matches(&pattern, path)),
    }
}

fn path_matches(pattern: &[&str], path: &str) -> bool {
    let mut reachable = vec![false; pattern.len() + 1];
    reachable[0] = true;
    for (index, segment) in pattern.iter().enumerate() {
        if *segment == "**" {
            reachable[index + 1] = reachable[index];
        }
    }
    for part in path.split('/') {
        let mut previous = reachable[0];
        reachable[0] = false;
        for (index, segment) in pattern.iter().enumerate() {
            let next = if *segment == "**" {
                reachable[index] || reachable[index + 1]
            } else {
                previous && segment_matches(segment, part)
            };
            previous = std::mem::replace(&mut reachable[index + 1], next);
        }
        if !reachable.iter().any(|matched| *matched) {
            return false;
        }
    }
    reachable[pattern.len()]
}

fn segment_matches(pattern: &str, part: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == part;
    }
    let mut pattern = pattern.chars();
    let mut part = part.chars();
    let mut retry = None;
    while let Some(actual) = part.clone().next() {
        match pattern.next() {
            Some('*') => retry = Some((pattern.clone(), part.clone())),
            Some(expected) if expected == '?' || expected == actual => {
                part.next();
            }
            _ => {
                let Some((after_star, from)) = retry.as_mut() else {
                    return false;
                };
                from.next();
                pattern = after_star.clone();
                part = from.clone();
            }
        }
    }
    pattern.all(|remaining| remaining == '*')
}

fn missing_admission_fields(policy: &LifecyclePolicy) -> BTreeSet<String> {
    policy
        .rules
        .iter()
        .flat_map(|rule| &rule.admission_fields)
        .filter(|field| !admission_field_present(&policy.task["document"], field))
        .map(|field| format!("missing_{field}"))
        .collect()
}

fn admission_field_present(document: &Value, field: &str) -> bool {
    match ticket_fields::read(document, field) {
        Some(Field::Text(text)) => !text.trim().is_empty(),
        Some(Field::Items(items)) => {
            !items.is_empty() && items.iter().all(|item| !item.trim().is_empty())
        }
        Some(Field::ExternalReferences(items)) => !items.is_empty(),
        Some(Field::ExecutionRequirements(requirements)) => !requirements.is_empty(),
        Some(Field::Missing | Field::Malformed(_)) => false,
        Some(_) => true,
        None => match document.get(field) {
            Some(Value::String(text)) => !text.trim().is_empty(),
            Some(Value::Array(items)) => !items.is_empty(),
            Some(Value::Object(fields)) => !fields.is_empty(),
            Some(Value::Bool(_) | Value::Number(_)) => true,
            _ => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_execution_requirements_do_not_satisfy_admission() {
        let field = tixology::execution_capabilities::REQUIREMENTS_FIELD;
        assert!(!admission_field_present(&json!({field:{}}), field));
        assert!(admission_field_present(
            &json!({field:{"host.os":"linux"}}),
            field
        ));
    }
}
