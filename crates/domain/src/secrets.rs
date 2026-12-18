use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;
use serde_json::{Value, json};
use tixology_identity::SecretBinding;

use crate::{
    Failure, Operation,
    authority::{CLAIM, READ, SECRETS_MANAGE, is_nostr_principal},
    validate_id,
};

const MAX_TTL: i64 = 3600;
const MAX_RECIPIENTS: usize = 64;

#[cfg(test)]
mod recipient_tests;
mod recipients;

/// Authenticated host-only data binding issuance to a public project URL.
#[derive(Clone, Copy)]
pub enum SecretTransport<'a> {
    Http {
        deployment: &'a str,
    },
    Relay {
        deployment: &'a str,
        binding: &'a [u8],
        recipe: Option<&'a str>,
        event_id: &'a str,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Management {
    scope_kind: ScopeKind,
    scope_path: String,
    reference: String,
    manager: Option<String>,
    purpose: Option<String>,
    max_ttl: Option<i64>,
    recipients: Option<Vec<String>>,
    ttl: Option<i64>,
    checkout_generation: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ScopeKind {
    Root = 0,
    Project = 1,
    Task = 2,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuance {
    binding: SecretBinding,
    recipe_version: Option<String>,
    outcome: Option<String>,
    role: Option<CheckRole>,
    winner: Option<SecretBinding>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum CheckRole {
    Manager,
    Worker,
}

struct CatalogEntry {
    reference: String,
    purpose: String,
    max_ttl: i64,
    selected: Option<Checkout>,
}

#[derive(Deserialize)]
struct Checkout {
    manager: String,
    generation: String,
    expires_at: i64,
}

impl CatalogEntry {
    fn public(self) -> Value {
        let mut entry = json!({
            "reference": self.reference,
            "purpose": self.purpose,
            "max_ttl": self.max_ttl,
            "available": self.selected.is_some()
        });
        if let Some(selected) = self.selected {
            entry["manager"] = json!(selected.manager);
            entry["checkout_generation"] = json!(selected.generation);
            entry["checkout_expires_at"] = json!(selected.expires_at);
        }
        entry
    }
}

impl Operation<'_> {
    pub(super) fn manage_secrets(&self, action: &str) -> Result<Value, Failure> {
        self.manage_secrets_at(action, false)
    }

    pub(super) fn manage_secrets_at(
        &self,
        action: &str,
        deployment: bool,
    ) -> Result<Value, Failure> {
        let input: Management = self.parse()?;
        if deployment {
            if !matches!(input.scope_kind, ScopeKind::Root) {
                return Err(Failure::bad_request(
                    "deployment endpoint manages root scope",
                ));
            }
        } else if matches!(input.scope_kind, ScopeKind::Root)
            && crate::deployment::owns_project(self.db)?
        {
            return Err(Failure::new(
                403,
                "manage deployment root through /v1/deployment/secrets",
            ));
        }
        validate_id(&input.reference)?;
        if !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        let path = match input.scope_kind {
            ScopeKind::Task => {
                let task = self.load_node(&input.scope_path).map_err(|failure| {
                    if failure.status == 404 {
                        Failure::forbidden()
                    } else {
                        failure
                    }
                })?;
                if !task.path.starts_with("/task/") {
                    return Err(Failure::forbidden());
                }
                task.path
            }
            ScopeKind::Project | ScopeKind::Root if input.scope_path.is_empty() => "/task/".into(),
            _ => {
                return Err(Failure::bad_request(
                    "scope_path must be empty for root and project",
                ));
            }
        };
        let scope = [
            json!(input.scope_kind as u8),
            json!(path),
            json!(input.reference),
        ];
        match action {
            "checkout" | "renew" | "release" => self.update_checkout(action, &scope, &input),
            "designate" => {
                let grant = self
                    .delegable_parent(&path, SECRETS_MANAGE)?
                    .ok_or_else(Failure::forbidden)?;
                let manager = manager_key(input.manager.as_deref())?;
                if self.key_revoked(manager)? {
                    return Err(Failure::forbidden());
                }
                let purpose = input
                    .purpose
                    .as_deref()
                    .filter(|purpose| {
                        !purpose.trim().is_empty()
                            && purpose.len() <= 256
                            && !purpose.chars().any(char::is_control)
                    })
                    .ok_or_else(|| {
                        Failure::bad_request("purpose must contain 1 to 256 bytes of text")
                    })?;
                let max_ttl = lifetime(input.max_ttl)?;
                let mut recipients = input.recipients.unwrap_or_default();
                if recipients.len() > MAX_RECIPIENTS
                    || recipients.iter().any(|key| !is_nostr_principal(key))
                {
                    return Err(Failure::bad_request("invalid recipient allowlist"));
                }
                recipients.sort_unstable();
                recipients.dedup();
                let mut args = scope.to_vec();
                args.extend([
                    json!(manager),
                    json!(grant),
                    json!(purpose),
                    json!(max_ttl),
                    json!(json!(recipients).to_string()),
                ]);
                let existing = self.query(
                    "SELECT grant_id FROM secret_designations
                     WHERE scope_kind = ?1 AND scope_path = ?2 AND reference = ?3 AND manager = ?4",
                    &args[..4],
                )?;
                if let Some(row) = existing.first() {
                    if self.designation_live(&row["grant_id"], manager)? {
                        return Err(Failure::new(409, "designation already exists"));
                    }
                    // Remove the stale checkout by cascading only this manager's
                    // designation. A replacement always needs a new checkout.
                    self.query(
                        "DELETE FROM secret_designations
                         WHERE scope_kind = ?1 AND scope_path = ?2 AND reference = ?3 AND manager = ?4",
                        &args[..4],
                    )?;
                }
                if self
                    .query(
                        "INSERT INTO secret_designations VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                     ON CONFLICT DO NOTHING RETURNING manager",
                        &args,
                    )?
                    .is_empty()
                {
                    return Err(Failure::new(409, "designation already exists"));
                }
                Ok(json!({"reference":input.reference,"manager":manager}))
            }
            "withdraw" => {
                let mut args = scope.to_vec();
                args.push(json!(manager_key(input.manager.as_deref())?));
                self.withdraw_designation(&path, &args, deployment)?;
                Ok(json!({"reference":input.reference}))
            }
            "block" | "unblock" => {
                if matches!(input.scope_kind, ScopeKind::Root) {
                    return Err(Failure::bad_request("root scope cannot block inheritance"));
                }
                self.delegable_parent(&path, SECRETS_MANAGE)?
                    .ok_or_else(Failure::forbidden)?;
                let sql = if action == "block" {
                    "INSERT INTO secret_blocks VALUES (?1,?2,?3) ON CONFLICT DO NOTHING"
                } else {
                    "DELETE FROM secret_blocks
                     WHERE scope_kind = ?1 AND scope_path = ?2 AND reference = ?3"
                };
                self.query(sql, &scope)?;
                Ok(json!({"reference":input.reference}))
            }
            _ => unreachable!(),
        }
    }

    fn withdraw_designation(
        &self,
        path: &str,
        args: &[Value],
        deployment: bool,
    ) -> Result<(), Failure> {
        // The deployment view exposes the real ancestry directly. Project
        // projections store it separately so projected grants remain roots
        // for the existing authorization checks.
        let (parent, projected) = if deployment {
            ("g.parent_id", "")
        } else {
            (
                "coalesce(g.parent_id, p.parent_id)",
                "LEFT JOIN projected_grant_parents p ON p.grant_id = g.id",
            )
        };
        let lineage = self.query(
            &format!(
                "WITH RECURSIVE lineage(id, parent_id, depth) AS (
                     SELECT g.id, {parent}, 1 FROM secret_designations d
                     JOIN grants g ON g.id = d.grant_id {projected}
                     WHERE d.scope_kind = ?1 AND d.scope_path = ?2 AND d.reference = ?3 AND d.manager = ?4
                     UNION ALL
                     SELECT g.id, {parent}, l.depth + 1
                     FROM lineage l JOIN grants g ON g.id = l.parent_id {projected}
                     WHERE l.depth < 32
                 )
                 SELECT id FROM lineage"
            ),
            args,
        )?;
        let authorized = self.effective_grants()?.iter().any(|grant| {
            grant.can_delegate()
                && grant.actions & SECRETS_MANAGE != 0
                && path.starts_with(&grant.branch)
                && ((grant.depth == 1 && grant.deployment_depth.unwrap_or(1) == 1)
                    || lineage.iter().any(|row| row["id"] == grant.id))
        });
        if !authorized {
            return Err(Failure::forbidden());
        }
        self.query(
            "DELETE FROM secret_designations
             WHERE scope_kind = ?1 AND scope_path = ?2 AND reference = ?3 AND manager = ?4",
            args,
        )?;
        Ok(())
    }

    fn update_checkout(
        &self,
        action: &str,
        scope: &[Value],
        input: &Management,
    ) -> Result<Value, Failure> {
        let args = [scope, &[json!(self.req.principal)]].concat();
        let designation = self
            .query(
                "SELECT grant_id FROM secret_designations
             WHERE scope_kind = ?1 AND scope_path = ?2 AND reference = ?3 AND manager = ?4",
                &args,
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        if !self.designation_live(&designation["grant_id"], &self.req.principal)? {
            return Err(Failure::forbidden());
        }
        let active = self.query(
            "SELECT c.generation, c.expires_at, c.manager, d.grant_id
             FROM secret_checkouts c JOIN secret_designations d USING (scope_kind, scope_path, reference, manager)
             WHERE c.scope_kind = ?1 AND c.scope_path = ?2 AND c.reference = ?3",
            scope,
        )?.pop();
        let active = if let Some(row) = active
            && row["expires_at"].as_i64().ok_or_else(Failure::internal)? > self.req.now
            && self.designation_live(
                &row["grant_id"],
                row["manager"].as_str().ok_or_else(Failure::internal)?,
            )? {
            Some(row)
        } else {
            None
        };
        let generation = match action {
            "checkout" if active.is_none() => {
                self.delete_checkout(scope)?;
                self.req.event_id.as_str()
            }
            "checkout" => return Err(Failure::new(409, "reference already checked out")),
            _ => {
                let row = active
                    .as_ref()
                    .ok_or_else(|| Failure::new(409, "checkout is no longer active"))?;
                let generation = input
                    .checkout_generation
                    .as_deref()
                    .ok_or_else(|| Failure::bad_request("checkout_generation is required"))?;
                if row["manager"] != self.req.principal || row["generation"] != generation {
                    return Err(Failure::new(409, "checkout generation does not match"));
                }
                generation
            }
        };
        if action == "release" {
            self.delete_checkout(scope)?;
            return Ok(json!({"checkout_generation":generation}));
        }
        let expires_at = self.req.now + lifetime(input.ttl.or(Some(60)))?;
        let args = [args, vec![json!(generation), json!(expires_at)]].concat();
        self.query(
            "INSERT INTO secret_checkouts VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(scope_kind,scope_path,reference) DO UPDATE SET expires_at = excluded.expires_at",
            &args,
        )?;
        Ok(json!({"checkout_generation":generation,"expires_at":expires_at}))
    }

    fn delete_checkout(&self, scope: &[Value]) -> Result<(), Failure> {
        self.query(
            "DELETE FROM secret_checkouts WHERE scope_kind = ?1 AND scope_path = ?2 AND reference = ?3",
            scope,
        )?;
        Ok(())
    }

    fn designation_live(&self, grant: &Value, manager: &str) -> Result<bool, Failure> {
        let grant = grant.as_str().ok_or_else(Failure::internal)?;
        Ok(!self.key_revoked(manager)?
            && self
                .live_grant(grant)?
                .is_some_and(|grant| grant.actions & SECRETS_MANAGE != 0))
    }

    fn live_worker(
        &self,
        ticket: &str,
        worker: &str,
        generation: &str,
    ) -> Result<(String, i64), Failure> {
        validate_id(ticket)?;
        if !is_nostr_principal(worker)
            || !is_nostr_principal(generation)
            || self.key_revoked(worker)?
        {
            return Err(Failure::forbidden());
        }
        let report_ineligibility = self.mechanism == Some("nostr") && self.req.principal == worker;
        let lease = self.query(
            "SELECT n.path, n.document, l.expires_at FROM task_leases l JOIN nodes n ON n.id = l.task_id
             WHERE l.task_id = ?1 AND l.owner = ?2 AND l.generation = ?3 AND l.expires_at > ?4",
            &[json!(ticket), json!(worker), json!(generation), json!(self.req.now)],
        )?.pop();
        let context = match lease {
            Some(lease) => lease,
            None if report_ineligibility => {
                // A revocation can delete the lease before the worker checks its cache.
                // Only inspect a proven acquisition belonging to this caller.
                self.query(
                    "SELECT n.path, n.document
                     FROM task_claim_acquisitions a
                     JOIN claim_eligibility_acquisitions e ON e.generation = a.generation
                     JOIN claim_eligibility_sessions s ON s.session = e.session
                     JOIN nodes n ON n.id = a.task_id
                     WHERE a.generation = ?3 AND a.task_id = ?1 AND a.owner = ?2
                       AND e.session = ?2 AND s.expires_at > ?4
                       AND NOT EXISTS (SELECT 1 FROM task_leases WHERE task_id = a.task_id)",
                    &[
                        json!(ticket),
                        json!(worker),
                        json!(generation),
                        json!(self.req.now),
                    ],
                )?
                .pop()
                .ok_or_else(Failure::forbidden)?
            }
            None => return Err(Failure::forbidden()),
        };
        let path = context["path"].as_str().ok_or_else(Failure::internal)?;
        if !self.permitted_for(worker, "task", path, READ)?
            || !self.permitted_for(worker, "task", path, CLAIM)?
        {
            return Err(Failure::forbidden());
        }
        let document = context["document"].as_str().ok_or_else(Failure::internal)?;
        let eligibility_expiry = self
            .retained_claim_eligibility(path, document, worker, &json!(generation))
            .map_err(|error| {
                if report_ineligibility && error.status == 409 {
                    Failure {
                        status: 403,
                        body: json!({
                            "code": tixology::secret_authorization::WORKER_INELIGIBLE,
                            "error": tixology::secret_authorization::WORKER_INELIGIBLE_MESSAGE,
                        }),
                    }
                } else if error.status >= 500 {
                    error
                } else {
                    Failure::forbidden()
                }
            })?;
        // Acquisition provenance can explain a denial. Delivery always requires a live lease.
        let lease_expiry = context["expires_at"]
            .as_i64()
            .ok_or_else(Failure::forbidden)?;
        Ok((
            path.to_owned(),
            lease_expiry.min(eligibility_expiry.unwrap_or(i64::MAX)),
        ))
    }

    fn secret_catalog(
        &self,
        path: &str,
        worker: &str,
        references: Option<&[&str]>,
    ) -> Result<BTreeMap<String, CatalogEntry>, Failure> {
        // Resolve a scope for each reference before considering availability or
        // recipient policy. A closer reservation must never leak an inherited manager.
        let paths: Vec<_> = path
            .match_indices('/')
            .skip(1)
            .map(|(slash, _)| &path[..=slash])
            .collect();
        let rows = self.query(
            "WITH eligible(scope_kind,scope_path) AS (
                 VALUES (0,'/task/'), (1,'/task/')
                 UNION ALL SELECT 2,value FROM json_each(?1)
             ), scopes AS (
                 SELECT d.scope_kind,d.scope_path,d.reference,0 AS blocked FROM eligible e
                 CROSS JOIN secret_designations d USING (scope_kind,scope_path)
                 WHERE (?2 IS NULL OR d.reference IN (SELECT value FROM json_each(?2)))
                 UNION
                 SELECT b.scope_kind,b.scope_path,b.reference,1 FROM eligible e
                 CROSS JOIN secret_blocks b USING (scope_kind,scope_path)
                 WHERE (?2 IS NULL OR b.reference IN (SELECT value FROM json_each(?2)))
             ), selected AS (
                 SELECT *, row_number() OVER (
                     PARTITION BY reference ORDER BY scope_kind DESC, length(scope_path) DESC, blocked ASC
                 ) AS priority FROM scopes
             )
             SELECT s.reference,d.purpose,d.max_ttl,d.recipients,d.grant_id,d.manager AS designated_manager,
                    c.manager,c.generation,c.expires_at
             FROM selected s JOIN secret_designations d USING(scope_kind,scope_path,reference)
             LEFT JOIN secret_checkouts c ON
                 (c.scope_kind,c.scope_path,c.reference,c.manager) = (d.scope_kind,d.scope_path,d.reference,d.manager)
                 AND c.expires_at > ?3
             WHERE s.priority = 1 AND s.blocked = 0
             ORDER BY s.reference, d.manager",
            &[json!(json!(paths).to_string()),json!(references.map(|names| json!(names).to_string())),json!(self.req.now)],
        )?;
        let mut entries = BTreeMap::new();
        let mut live_designations = HashMap::new();
        for row in rows {
            let allowlist: Vec<String> =
                serde_json::from_str(row["recipients"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            if allowlist
                .binary_search_by(|candidate| candidate.as_str().cmp(worker))
                .is_err()
            {
                continue;
            }
            let manager = row["designated_manager"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let grant = row["grant_id"].as_str().ok_or_else(Failure::internal)?;
            let key = (grant.to_owned(), manager.to_owned());
            let live = if let Some(live) = live_designations.get(&key) {
                *live
            } else {
                let live = self.designation_live(&row["grant_id"], manager)?;
                live_designations.insert(key, live);
                live
            };
            if !live {
                continue;
            }
            let reference = row["reference"].as_str().ok_or_else(Failure::internal)?;
            let purpose = row["purpose"].as_str().ok_or_else(Failure::internal)?;
            let max_ttl = row["max_ttl"].as_i64().ok_or_else(Failure::internal)?;
            let entry = entries
                .entry(reference.to_owned())
                .or_insert_with(|| CatalogEntry {
                    reference: reference.to_owned(),
                    purpose: purpose.to_owned(),
                    max_ttl,
                    selected: None,
                });
            if row["manager"].is_string() {
                entry.purpose = purpose.to_owned();
                entry.max_ttl = max_ttl;
                entry.selected =
                    Some(serde_json::from_value(row).map_err(|_| Failure::internal())?);
            }
        }
        Ok(entries)
    }

    pub(super) fn claim_secret_catalog(
        &self,
        ticket: &str,
        generation: &str,
    ) -> Result<Value, Failure> {
        if !is_nostr_principal(&self.req.principal) {
            return Ok(json!([]));
        }
        let (path, _) = self.live_worker(ticket, &self.req.principal, generation)?;
        self.context_secret_catalog(&path)
    }

    pub(super) fn context_secret_catalog(&self, path: &str) -> Result<Value, Failure> {
        if !is_nostr_principal(&self.req.principal) {
            return Ok(json!([]));
        }
        let entries: Vec<_> = self
            .secret_catalog(path, &self.req.principal, None)?
            .into_values()
            .map(CatalogEntry::public)
            .collect();
        Ok(json!(entries))
    }

    pub(super) fn get_secret_catalog(&self, ticket: &str) -> Result<Value, Failure> {
        if !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        let generation = self
            .req
            .route
            .split_once('?')
            .and_then(|(_, query)| query.strip_prefix("lease_generation="))
            .ok_or_else(|| Failure::bad_request("lease_generation is required"))?;
        let Some((generation, revision)) = generation.split_once("&revision=") else {
            return Ok(json!({"catalog": self.claim_secret_catalog(ticket, generation)?}));
        };
        let revision = revision
            .parse::<i64>()
            .ok()
            .filter(|revision| *revision > 0)
            .ok_or_else(|| Failure::bad_request("invalid expected work revision"))?;
        if self.mechanism != Some("nostr") {
            return Err(Failure::forbidden());
        }
        let (path, expires_at) = self.live_worker(ticket, &self.req.principal, generation)?;
        if self.effective_work_revision(ticket)? != Some(revision) {
            return Err(Failure::new(409, "task work revision changed"));
        }
        let task = self.work_revision_content(ticket, revision)?;
        let required = Self::secret_names(Self::effective_secret_entries(&task)?)?;
        let catalog: Vec<_> = self
            .secret_catalog(&path, &self.req.principal, Some(&required))?
            .into_values()
            .map(CatalogEntry::public)
            .collect();
        Ok(
            json!({"revision":revision,"expires_at":expires_at,"required":required,"catalog":catalog}),
        )
    }

    fn effective_secret_entries(task: &Value) -> Result<&[Value], Failure> {
        let Some(requirements) = task["document"].get(crate::secret_authoring::FIELD) else {
            return Ok(&[]);
        };
        requirements["effective"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| Failure::new(409, "task secret references require authoring review"))
    }

    fn secret_names(entries: &[Value]) -> Result<Vec<&str>, Failure> {
        entries
            .iter()
            .map(|entry| entry["reference"].as_str().ok_or_else(Failure::internal))
            .collect()
    }

    pub(super) fn task_secret_readiness(&self, ticket: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            worker: String,
            expected_revision: Option<i64>,
        }

        let input: Input = self.parse()?;
        let node = self.load_node(ticket)?;
        if !node.path.starts_with("/task/") || !self.permitted("task", &node.path, READ)? {
            return Err(crate::forest::not_found());
        }
        let effective = self.effective_work_revision(ticket)?;
        let revision = effective.unwrap_or(node.version);
        if input
            .expected_revision
            .is_some_and(|expected| expected != revision)
        {
            return Err(Failure::new(409, "task work revision changed"));
        }
        let task = match effective {
            Some(revision) => self.work_revision_content(ticket, revision)?,
            None => node.response()?,
        };
        let entries = Self::effective_secret_entries(&task)?;
        if entries.is_empty() {
            return Ok(json!({"task":ticket,"revision":revision,"references":[]}));
        }
        if !is_nostr_principal(&self.req.principal)
            || !self.permitted("task", &node.path, SECRETS_MANAGE)?
        {
            return Err(Failure::forbidden());
        }
        let names = Self::secret_names(entries)?;
        let can_claim = is_nostr_principal(&input.worker)
            && !self.key_revoked(&input.worker)?
            && self.permitted_for(&input.worker, "task", &node.path, READ)?
            && self.permitted_for(&input.worker, "task", &node.path, CLAIM)?;
        let selected = if can_claim {
            self.secret_catalog(&node.path, &input.worker, Some(&names))?
        } else {
            BTreeMap::new()
        };
        let mut references = Vec::with_capacity(names.len());
        for name in names {
            let mut reference = json!({"reference": name, "status":"checkout_unavailable"});
            if let Some(checkout) = selected.get(name).and_then(|entry| entry.selected.as_ref()) {
                reference = json!({
                    "reference":name,
                    "status":"checked_out",
                    "manager":checkout.manager,
                    "checkout_generation":checkout.generation,
                    "checkout_expires_at":checkout.expires_at,
                });
            }
            references.push(reference);
        }
        Ok(json!({"task":ticket,"revision":revision,"references":references}))
    }

    pub(super) fn authorize_secret_relay(&self) -> Result<Value, Failure> {
        if !is_nostr_principal(&self.req.principal)
            || self.req.route != "/secrets/relay"
            || !self.req.body.is_empty()
        {
            return Err(Failure::forbidden());
        }
        if self
            .effective_grants()?
            .iter()
            .any(|grant| grant.actions & CLAIM != 0)
        {
            return Ok(json!({}));
        }
        for designation in self.query(
            "SELECT DISTINCT grant_id FROM secret_designations WHERE manager = ?1",
            &[json!(self.req.principal)],
        )? {
            if self.designation_live(&designation["grant_id"], &self.req.principal)? {
                return Ok(json!({}));
            }
        }
        Err(Failure::forbidden())
    }

    fn active_binding(&self, binding: &SecretBinding) -> Result<i64, Failure> {
        let expires_at = self.binding_scope(binding)?;
        self.check_recipient(binding)
            .map(|recipient_expiry| expires_at.min(recipient_expiry))
    }

    fn binding_scope(&self, binding: &SecretBinding) -> Result<i64, Failure> {
        validate_id(&binding.reference)?;
        validate_id(&binding.request_id)?;
        if binding.expires_at <= self.req.now || !is_nostr_principal(&binding.checkout_generation) {
            return Err(Failure::forbidden());
        }
        let (path, lease_expiry) =
            self.live_worker(&binding.ticket, &binding.worker, &binding.lease_generation)?;
        if let Some(recipient) = &binding.recipient {
            if !recipient.valid_for(&binding.worker, &binding.manager)
                || self.effective_work_revision(&binding.ticket)? != Some(recipient.revision)
            {
                return Err(Failure::forbidden());
            }
            let task = self.work_revision_content(&binding.ticket, recipient.revision)?;
            if !Self::secret_names(Self::effective_secret_entries(&task)?)?
                .contains(&binding.reference.as_str())
            {
                return Err(Failure::forbidden());
            }
        }
        let entry = self
            .secret_catalog(&path, &binding.worker, Some(&[binding.reference.as_str()]))?
            .remove(&binding.reference)
            .ok_or_else(Failure::forbidden)?;
        let selected = entry.selected.ok_or_else(Failure::forbidden)?;
        if selected.manager != binding.manager
            || selected.generation != binding.checkout_generation
            || binding.expires_at > self.req.now + entry.max_ttl
        {
            return Err(Failure::forbidden());
        }
        Ok(binding
            .expires_at
            .min(lease_expiry)
            .min(selected.expires_at))
    }

    pub(super) fn secret_issuance(
        &self,
        action: &str,
        transport: Option<SecretTransport<'_>>,
    ) -> Result<Value, Failure> {
        let input: Issuance = self.parse()?;
        let binding = &input.binding;
        if !matches!(transport, Some(SecretTransport::Http { deployment }) if deployment == binding.deployment)
        {
            return Err(Failure::forbidden());
        }
        let role = if action == "discard" {
            CheckRole::Worker
        } else if matches!(action, "check" | "status") {
            input.role.unwrap_or_else(|| {
                if self.req.principal == binding.manager && self.req.principal != binding.worker {
                    CheckRole::Manager
                } else {
                    CheckRole::Worker
                }
            })
        } else {
            CheckRole::Manager
        };
        let participant = match role {
            CheckRole::Manager => &binding.manager,
            CheckRole::Worker => &binding.worker,
        };
        if &self.req.principal != participant {
            return Err(Failure::forbidden());
        }
        let expires_at = self.active_binding(binding)?;
        let args = binding_args(binding)?;
        let row = self.issuance_row(&args)?;
        let state = row["status"].as_str().ok_or_else(Failure::internal)?;
        let discarded_for = row["discarded_for"].as_str();
        if action == "discard" {
            let winner = input
                .winner
                .as_ref()
                .ok_or_else(|| Failure::bad_request("winner binding is required"))?;
            return self.discard_delivery(binding, winner, &row, &args);
        }
        if action == "status" {
            let state = if discarded_for.is_some() {
                "discarded"
            } else {
                state
            };
            return Ok(json!({"state":state,"expires_at":expires_at}));
        }
        if action == "check" {
            return match role {
                CheckRole::Worker if state == "delivered" && discarded_for.is_none() => {
                    Ok(json!({"expires_at":expires_at}))
                }
                CheckRole::Manager if matches!(state, "requested" | "pending" | "delivered") => {
                    let mut response = json!({"expires_at":expires_at});
                    if let Some(winner) = discarded_for {
                        response["discarded_for"] = json!(winner);
                    }
                    Ok(response)
                }
                _ => Err(Failure::forbidden()),
            };
        }
        if discarded_for.is_some() {
            return Err(Failure::new(409, "issuance request is closed"));
        }
        let version = recipe_version(input.recipe_version.as_deref())?;
        if row["recipe_version"]
            .as_str()
            .is_some_and(|previous| previous != version)
        {
            return Err(Failure::new(409, "recipe version does not match"));
        }
        let next = match action {
            "begin" if state == "requested" => "pending",
            "begin" => return Ok(json!({"state": state})),
            "outcome" if state == "pending" || state == "requested" => input
                .outcome
                .as_deref()
                .filter(|state| matches!(*state, "denied" | "uncertain" | "unavailable"))
                .ok_or_else(|| Failure::bad_request("invalid issuance outcome"))?,
            "outcome" if Some(state) == input.outcome.as_deref() => {
                return Ok(json!({"state":state}));
            }
            _ => return Err(Failure::new(409, "issuance outcome already recorded")),
        };
        self.update_issuance(&args, next, version)?;
        Ok(json!({"state":if action == "begin" { "started" } else { next }}))
    }

    fn discard_delivery(
        &self,
        loser: &SecretBinding,
        winner: &SecretBinding,
        loser_row: &Value,
        args: &[Value],
    ) -> Result<Value, Failure> {
        if loser.request_id == winner.request_id
            || loser.deployment != winner.deployment
            || loser.ticket != winner.ticket
            || loser.worker != winner.worker
            || loser.lease_generation != winner.lease_generation
            || loser.reference != winner.reference
            || loser.manager != winner.manager
            || loser.checkout_generation != winner.checkout_generation
            || loser.recipient != winner.recipient
            || loser_row["status"] != "delivered"
        {
            return Err(Failure::forbidden());
        }
        self.active_binding(winner)?;
        let winner_row = self.issuance_row(&binding_args(winner)?)?;
        if winner_row["status"] != "delivered" {
            return Err(Failure::forbidden());
        }
        if loser_row["discarded_for"] == winner.request_id {
            return Ok(json!({"state":"discarded"}));
        }
        if !loser_row["discarded_for"].is_null() || !winner_row["discarded_for"].is_null() {
            return Err(Failure::new(409, "issuance request is closed"));
        }
        let args = [args, &[json!(winner.request_id), json!(self.req.now)]].concat();
        self.query(
            "UPDATE secret_issuance SET discarded_for = ?3, changed_at = ?4
             WHERE request_id = ?1 AND binding = ?2",
            &args,
        )?;
        Ok(json!({"state":"discarded"}))
    }

    pub(super) fn relay_secret(
        &self,
        deployment: &str,
        binding: &[u8],
        recipe: Option<&str>,
        event_id: &str,
    ) -> Result<Value, Failure> {
        let binding: SecretBinding = crate::parse_body(binding)?;
        let (sender, recipient) = if recipe.is_some() {
            (&binding.manager, &binding.worker)
        } else {
            (&binding.worker, &binding.manager)
        };
        if binding.deployment != deployment || sender != &self.req.principal {
            return Err(Failure::forbidden());
        }
        self.active_binding(&binding)?;
        let args = binding_args(&binding)?;
        if let Some(version) = recipe {
            let version = recipe_version(Some(version))?;
            let row = self.issuance_row(&args)?;
            if row["recipe_version"] != version || !row["discarded_for"].is_null() {
                return Err(Failure::forbidden());
            }
            if !matches!(row["status"].as_str(), Some("pending" | "delivered")) {
                return Err(Failure::forbidden());
            }
            if row["last_delivery_event"] != event_id {
                let args = [&args[..], &[json!(event_id), json!(self.req.now)]].concat();
                self.query(
                    "UPDATE secret_issuance
                     SET status = 'delivered', delivery_event = coalesce(delivery_event, ?3),
                         last_delivery_event = ?3, changed_at = ?4
                     WHERE request_id = ?1 AND binding = ?2",
                    &args,
                )?;
            }
        } else {
            let args = [&args[..], &[json!(event_id), json!(self.req.now)]].concat();
            self.query(
                "INSERT INTO secret_issuance
                 (request_id,binding,status,request_event,requested_at,changed_at)
                 VALUES (?1,?2,'requested',?3,?4,?4) ON CONFLICT(request_id) DO NOTHING",
                &args,
            )?;
            let row = self.issuance_row(&args[..2])?;
            if !row["discarded_for"].is_null()
                || !matches!(
                    row["status"].as_str(),
                    Some("requested" | "pending" | "delivered")
                )
            {
                return Err(Failure::new(409, "issuance request is closed"));
            }
        }
        Ok(json!({"recipient":recipient,"request_id":binding.request_id}))
    }

    fn issuance_row(&self, args: &[Value]) -> Result<Value, Failure> {
        self.query(
            "SELECT status,recipe_version,last_delivery_event,discarded_for FROM secret_issuance WHERE request_id = ?1 AND binding = ?2",
            args,
        )?.pop().ok_or_else(Failure::forbidden)
    }

    fn update_issuance(&self, args: &[Value], state: &str, version: &str) -> Result<(), Failure> {
        let args = [args, &[json!(state), json!(version), json!(self.req.now)]].concat();
        self.query(
            "UPDATE secret_issuance SET status = ?3, recipe_version = ?4, changed_at = ?5
             WHERE request_id = ?1 AND binding = ?2",
            &args,
        )?;
        Ok(())
    }
}

fn binding_args(binding: &SecretBinding) -> Result<[Value; 2], Failure> {
    Ok([
        json!(binding.request_id),
        json!(serde_json::to_string(binding).map_err(|_| Failure::internal())?),
    ])
}

fn manager_key(manager: Option<&str>) -> Result<&str, Failure> {
    manager
        .filter(|key| is_nostr_principal(key))
        .ok_or_else(|| Failure::bad_request("manager must be a lowercase hex Nostr key"))
}

fn lifetime(ttl: Option<i64>) -> Result<i64, Failure> {
    ttl.filter(|ttl| (1..=MAX_TTL).contains(ttl))
        .ok_or_else(|| Failure::bad_request("lifetime must be 1 to 3600 seconds"))
}

fn recipe_version(version: Option<&str>) -> Result<&str, Failure> {
    let version = version.ok_or_else(|| Failure::bad_request("recipe_version is required"))?;
    validate_id(version)?;
    Ok(version)
}
