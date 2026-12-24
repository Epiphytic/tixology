use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Db, Failure, Operation,
    authority::{READ, validate_principal},
    forest::{not_found, tree},
};

use super::{
    rdf::{iris, parse_graph, read_graph},
    validate_binding,
};

pub mod delivery;

const MAX_PROJECT_BINDINGS: i64 = 8;
const MAX_RETAINED_BYTES: i64 = 16 * 1024 * 1024;
const MAX_DELIVERY_EVENT_BYTES: i64 = 6 * 1024 * 1024;
const MAX_BASELINE_SOURCES: usize = 1024;
const MAX_PENDING_EVENTS: u32 = 20;
const EVENT_CHARGE: i64 = 256;
// validate_binding rejects control characters in all import sources.
const SCHEMA_PREFIX: &str = "\u{1f}schema:";

pub(super) fn has_mirror_schema(db: &dyn Db) -> Result<bool, Failure> {
    db.query(
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_mirror_deleted_heads'",
        &[],
    )
    .map(|rows| !rows.is_empty())
    .map_err(|_| Failure::internal())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bind {
    scope: String,
    repository: String,
    branch: String,
    publishing_actor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    scope: String,
    publishing_actor: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    scope: String,
    after_sequence: Option<i64>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retry {
    scope: String,
    generation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    destination: String,
    source: String,
    expected_version: i64,
}

#[derive(Deserialize)]
struct Binding {
    scope: String,
    repository: String,
    branch: String,
    publishing_actor: String,
    last_sequence: i64,
    used_bytes: i64,
    interrupted: u8,
}

impl Binding {
    fn response(&self, previous_coverage_ended: bool) -> Value {
        json!({
            "scope": self.scope, "repository": self.repository, "branch": self.branch,
            "publishing_actor": self.publishing_actor, "last_sequence": self.last_sequence,
            "coverage": if self.interrupted == 0 { "active" } else { "interrupted" },
            "previous_coverage_ended": previous_coverage_ended,
        })
    }
}

#[derive(Deserialize)]
struct SchemaRow {
    scope: String,
    name: String,
    version: String,
    turtle: String,
}

#[derive(Deserialize, Serialize)]
struct Snapshot {
    destination: String,
    source: String,
    version: i64,
    bytes: i64,
    #[serde(skip_serializing_if = "withdrawal_absent")]
    withdrawn: u8,
    #[serde(skip_serializing)]
    inline_turtle: Option<String>,
    #[serde(skip_serializing)]
    staged_version: Option<i64>,
}

fn withdrawal_absent(withdrawn: &u8) -> bool {
    *withdrawn == 0
}

impl Snapshot {
    fn charge(&self) -> i64 {
        self.bytes + EVENT_CHARGE + (self.destination.len() + self.source.len()) as i64
    }
}

fn validate_scope(scope: &str) -> Result<(), Failure> {
    if scope != "/" {
        tixology::validate_path(scope).map_err(|error| Failure::bad_request(error.to_string()))?;
        if !matches!(tree(scope), "spec" | "history") {
            return Err(Failure::bad_request(
                "mirror scope must be in the specification or history tree",
            ));
        }
    }
    Ok(())
}

fn validate_target(repository: &str, branch: &str) -> Result<(), Failure> {
    fn name(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 100
            && !matches!(value, "." | "..")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    }
    if !repository
        .split_once('/')
        .is_some_and(|(owner, repo)| name(owner) && name(repo))
    {
        return Err(Failure::bad_request(
            "repository must be a GitHub owner/name",
        ));
    }
    if branch.len() > 255
        || branch.starts_with('-')
        || branch.starts_with("refs/")
        || branch.ends_with('.')
        || branch.contains("..")
        || branch.contains("@{")
        || branch == "@"
        || branch
            .bytes()
            .any(|byte| byte <= b' ' || byte == 127 || b"~^:?*[\\".contains(&byte))
        || branch.split('/').any(|component| {
            component.is_empty() || component.starts_with('.') || component.ends_with(".lock")
        })
    {
        return Err(Failure::bad_request("invalid Git branch name"));
    }
    Ok(())
}

impl Operation<'_> {
    fn mirror_manage(&self, principal: &str, scope: &str) -> Result<bool, Failure> {
        if scope == "/" {
            return Ok(self.management_root(principal, "spec")?.is_some()
                && self.management_root(principal, "history")?.is_some());
        }
        if self.management_root(principal, tree(scope))?.is_some() {
            return Ok(true);
        }
        Ok(!self.query(
            "SELECT 1 FROM rdf_mirror_managers m JOIN grants issuer ON issuer.id=m.issuer_root
             WHERE m.principal=?1 AND substr(?2,1,length(m.scope))=m.scope
               AND issuer.revoked_at IS NULL AND (issuer.expires_at IS NULL OR issuer.expires_at>?3)
               AND NOT EXISTS (SELECT 1 FROM revoked_keys r WHERE r.principal IN (m.principal,issuer.recipient))
             LIMIT 1",
            &[json!(principal), json!(scope), json!(self.req.now)],
        )?.is_empty())
    }

    fn mirror_scope_authorized(&self, principal: &str, scope: &str) -> Result<bool, Failure> {
        Ok(self.mirror_manage(principal, scope)?
            && (scope == "/" || self.permitted_for(principal, tree(scope), scope, READ)?))
    }

    fn require_mirror_scope(&self, scope: &str) -> Result<(), Failure> {
        validate_scope(scope)?;
        if !self.mirror_scope_authorized(&self.req.principal, scope)? {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(crate) fn set_rdf_mirror_authority(&self) -> Result<Value, Failure> {
        let input: Authority = self.parse()?;
        validate_scope(&input.scope)?;
        validate_principal(&input.publishing_actor)?;
        let root = self
            .management_root(&self.req.principal, tree(&input.scope))?
            .ok_or_else(Failure::forbidden)?;
        if input.enabled {
            self.query(
                "INSERT INTO rdf_mirror_managers(scope,principal,issuer_root) VALUES (?1,?2,?3)
                 ON CONFLICT(scope,principal) DO UPDATE SET issuer_root=excluded.issuer_root",
                &[
                    json!(input.scope),
                    json!(input.publishing_actor),
                    json!(root),
                ],
            )?;
        } else {
            self.query(
                "DELETE FROM rdf_mirror_managers WHERE scope=?1 AND principal=?2",
                &[json!(input.scope), json!(input.publishing_actor)],
            )?;
        }
        Ok(
            json!({"scope":input.scope,"publishing_actor":input.publishing_actor,"enabled":input.enabled}),
        )
    }

    fn mirror_binding(&self, scope: &str) -> Result<Binding, Failure> {
        self.query(
            "SELECT * FROM rdf_mirror_bindings WHERE scope=?1",
            &[json!(scope)],
        )?
        .pop()
        .ok_or_else(|| Failure::new(404, "mirror binding not found"))
        .and_then(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    }

    fn previous_mirror_coverage_ended(&self, scope: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 FROM rdf_mirror_previous_coverage WHERE scope=?1",
                &[json!(scope)],
            )?
            .is_empty())
    }

    pub(crate) fn bind_rdf_mirror(&self) -> Result<Value, Failure> {
        let input: Bind = self.parse()?;
        self.require_mirror_scope(&input.scope)?;
        if input.publishing_actor != self.req.principal {
            return Err(Failure::forbidden());
        }
        validate_target(&input.repository, &input.branch)?;
        let repository = input.repository.to_ascii_lowercase();
        if !self.query(
            "SELECT 1 FROM rdf_mirror_bindings WHERE scope=?1 OR (repository=?2 AND branch=?3) LIMIT 1",
            &[json!(input.scope), json!(repository), json!(input.branch)],
        )?.is_empty() {
            return Err(Failure::new(409, "mirror scope or Git branch is already bound"));
        }
        if !self
            .query(
                "SELECT 1 FROM rdf_mirror_bindings LIMIT 1 OFFSET ?1",
                &[json!(MAX_PROJECT_BINDINGS - 1)],
            )?
            .is_empty()
        {
            return Err(Failure::new(429, "mirror project binding quota exhausted"));
        }

        if self.query(
            "INSERT INTO rdf_mirror_bindings(scope,repository,branch,publishing_actor,baseline_sequence)
             SELECT ?1,?2,?3,?4,value FROM rdf_publication_sequence WHERE singleton=1
             ON CONFLICT DO NOTHING RETURNING scope",
            &[json!(input.scope), json!(repository), json!(input.branch), json!(input.publishing_actor)],
        )?.is_empty() {
            return Err(Failure::new(409, "mirror scope or Git branch is already bound"));
        }
        let binding = self.mirror_binding(&input.scope)?;
        self.insert_mirror_event(&binding, 0, "baseline")?;

        let mut cursor = (String::new(), String::new());
        let event_limit = if delivery::installed(self.db)? {
            MAX_DELIVERY_EVENT_BYTES
        } else {
            MAX_RETAINED_BYTES
        };
        let mut total_bytes = EVENT_CHARGE;
        let mut count = 0;
        let mut retain = |snapshot: Snapshot| {
            total_bytes += snapshot.charge();
            count += 1;
            if total_bytes > event_limit || count > MAX_BASELINE_SOURCES {
                return Err(Failure::new(429, "mirror baseline exceeds storage quota"));
            }
            self.insert_mirror_snapshot(&binding.scope, 0, &snapshot)
        };
        loop {
            let rows = self.query(
                "SELECT destination,source FROM import_graphs
                 WHERE substr(destination,1,length(?1))=?1 AND substr(destination,1,6)<>'/task/'
                   AND (destination,source)>(?2,?3)
                 ORDER BY destination,source LIMIT 64",
                &[json!(input.scope), json!(cursor.0), json!(cursor.1)],
            )?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                cursor = serde_json::from_value::<(String, String)>(json!([
                    row["destination"],
                    row["source"]
                ]))
                .map_err(|_| Failure::internal())?;
                if let Some(snapshot) =
                    self.capture_mirror_snapshot(&binding, &cursor.0, &cursor.1)?
                {
                    retain(snapshot)?;
                }
            }
        }
        // Historical mirror stores predate the schema registry.
        if !self
            .query(
                "SELECT 1 FROM sqlite_schema WHERE name='schema_versions'",
                &[],
            )?
            .is_empty()
        {
            let mut cursor = (binding.scope.clone(), String::new(), String::new());
            loop {
                let rows = self.query(
                    "SELECT scope,name,version,turtle FROM schema_versions
                     WHERE (scope,name,version)>(?1,?2,?3) AND scope<?4
                     ORDER BY scope,name,version LIMIT 8",
                    &[
                        json!(cursor.0),
                        json!(cursor.1),
                        json!(cursor.2),
                        json!(format!("{}0", binding.scope.trim_end_matches('/'))),
                    ],
                )?;
                if rows.is_empty() {
                    break;
                }
                for row in rows {
                    let schema: SchemaRow =
                        serde_json::from_value(row).map_err(|_| Failure::internal())?;
                    if let Some(snapshot) = self.schema_snapshot(
                        &binding,
                        &schema.scope,
                        &schema.name,
                        &schema.version,
                        &schema.turtle,
                    )? {
                        retain(snapshot)?;
                    }
                    cursor = (schema.scope, schema.name, schema.version);
                }
            }
        }
        self.update_mirror_progress(&binding.scope, 0, total_bytes, false)?;
        Ok(binding.response(self.previous_mirror_coverage_ended(&input.scope)?))
    }

    pub(crate) fn unbind_rdf_mirror(&self) -> Result<Value, Failure> {
        let input: Scope = self.parse()?;
        self.require_mirror_scope(&input.scope)?;
        let ended = self
            .query(
                "DELETE FROM rdf_mirror_bindings WHERE scope=?1 RETURNING last_sequence",
                &[json!(input.scope)],
            )?
            .pop()
            .ok_or_else(|| Failure::new(404, "mirror binding not found"))?;
        self.query(
            "INSERT INTO rdf_mirror_previous_coverage(scope,last_sequence) VALUES (?1,?2)
             ON CONFLICT(scope) DO UPDATE SET last_sequence=excluded.last_sequence",
            &[json!(input.scope), ended["last_sequence"].clone()],
        )?;
        Ok(json!({"scope":input.scope,"unbound":true}))
    }

    fn mirror_operations_binding(&self, scope: &str) -> Result<(Binding, Value), Failure> {
        self.require_mirror_scope(scope)?;
        let binding = self.mirror_binding(scope)?;
        if self.req.principal != binding.publishing_actor {
            return Err(Failure::forbidden());
        }
        let baseline = self
            .query(
                "SELECT event_id,sequence FROM rdf_mirror_events WHERE scope=?1 AND sequence=0",
                &[json!(scope)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok((binding, baseline))
    }

    pub(crate) fn rdf_mirror_status(&self) -> Result<Value, Failure> {
        let input: Scope = self.parse()?;
        let (binding, baseline) = self.mirror_operations_binding(&input.scope)?;
        let installed = delivery::installed(self.db)?;
        let retry_available = installed && delivery::retry_installed(self.db)?;
        let checkpoint = if installed {
            self.query(
                "SELECT confirmed_sequence,confirmed_sha,diverged,suspect_sha
                 FROM rdf_mirror_delivery WHERE scope=?1",
                &[json!(input.scope)],
            )?
            .pop()
        } else {
            None
        };
        let checkpoint = checkpoint.as_ref().unwrap_or(&Value::Null);
        let retry = if retry_available {
            self.query(
                "SELECT retry_at,last_error FROM rdf_mirror_retry WHERE scope=?1",
                &[json!(input.scope)],
            )?
            .pop()
            .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        let confirmed = checkpoint["confirmed_sequence"].as_i64().unwrap_or(-1);
        let state = if !retry_available {
            "disabled"
        } else if checkpoint["diverged"] == 1 {
            "diverged"
        } else if !checkpoint["suspect_sha"].is_null() {
            "checking_branch"
        } else if !retry["last_error"].is_null() {
            "retrying"
        } else if binding.last_sequence == confirmed {
            "current"
        } else {
            "pending"
        };
        let mut response = binding.response(self.previous_mirror_coverage_ended(&input.scope)?);
        response["generation"] = baseline["event_id"].clone();
        response["baseline_sequence"] = baseline["sequence"].clone();
        response["confirmed_sequence"] = json!(confirmed);
        response["confirmed_sha"] = if confirmed >= 0 {
            checkpoint["confirmed_sha"].clone()
        } else {
            Value::Null
        };
        response["backlog"] = json!(binding.last_sequence - confirmed);
        response["delivery"] = json!(state);
        response["last_error"] = retry["last_error"].clone();
        response["retry_at"] = retry["retry_at"].clone();
        Ok(response)
    }

    pub(crate) fn retry_rdf_mirror(&self) -> Result<Value, Failure> {
        let input: Retry = self.parse()?;
        let (_, baseline) = self.mirror_operations_binding(&input.scope)?;
        if baseline["event_id"] != input.generation {
            return Err(Failure::new(409, "mirror binding generation changed"));
        }
        if !delivery::retry_installed(self.db)? {
            return Err(Failure::new(409, "mirror delivery is disabled"));
        }
        self.query(
            "UPDATE rdf_mirror_delivery SET diverged=0,suspect_sha=NULL WHERE scope=?1",
            &[json!(input.scope)],
        )?;
        delivery::clear_retry(self.db, &input.scope)?;
        Ok(json!({"scope": input.scope, "generation": input.generation, "retry": true}))
    }

    pub(crate) fn pending_rdf_mirror(&self) -> Result<Value, Failure> {
        let input: Pending = self.parse()?;
        self.require_mirror_scope(&input.scope)?;
        let mut after = input.after_sequence.unwrap_or(-1);
        let limit = input.limit.unwrap_or(MAX_PENDING_EVENTS);
        if after < -1 || !(1..=MAX_PENDING_EVENTS).contains(&limit) {
            return Err(Failure::bad_request(
                "invalid mirror inspection cursor or limit",
            ));
        }
        let binding = self.mirror_binding(&input.scope)?;
        if !self.mirror_scope_authorized(&binding.publishing_actor, &binding.scope)? {
            return Err(Failure::forbidden());
        }
        if delivery::installed(self.db)?
            && let Some(checkpoint) = self
                .query(
                    "SELECT confirmed_sequence FROM rdf_mirror_delivery WHERE scope=?1",
                    &[json!(input.scope)],
                )?
                .first()
        {
            after = after.max(
                checkpoint["confirmed_sequence"]
                    .as_i64()
                    .ok_or_else(Failure::internal)?,
            );
        }
        let mut events = self.query(
            "SELECT sequence,event_id,operation FROM rdf_mirror_events
             WHERE scope=?1 AND sequence>?2 ORDER BY sequence LIMIT ?3",
            &[json!(input.scope), json!(after), json!(limit)],
        )?;
        for event in &mut events {
            let mut snapshots = Vec::new();
            for row in self.query(
                "SELECT destination,source,version,inline_turtle,staged_version,bytes,withdrawn
                 FROM rdf_mirror_snapshots WHERE scope=?1 AND sequence=?2 ORDER BY destination,source",
                &[json!(input.scope), event["sequence"].clone()],
            )? {
                let snapshot: Snapshot = serde_json::from_value(row).map_err(|_| Failure::internal())?;
                let staged;
                let document = if let Some(version) = snapshot.staged_version {
                    staged = self.load_rdf_publication(&snapshot.destination, &snapshot.source, version)?;
                    staged.as_str()
                } else {
                    snapshot.inline_turtle.as_deref().unwrap_or_default()
                };
                if (snapshot.withdrawn == 0
                    && !self.mirror_snapshot_readable(&binding.publishing_actor, &snapshot.destination, &snapshot.source, document)?)
                    || (self.req.principal != binding.publishing_actor
                        && !self.mirror_snapshot_readable(&self.req.principal, &snapshot.destination, &snapshot.source, document)?)
                {
                    return Err(Failure::forbidden());
                }
                snapshots.push(snapshot);
            }
            event["snapshots"] = json!(snapshots);
        }
        let mut response = binding.response(self.previous_mirror_coverage_ended(&input.scope)?);
        response["next_after_sequence"] = events
            .last()
            .and_then(|event| event["sequence"].as_i64())
            .filter(|sequence| *sequence < binding.last_sequence)
            .map_or(Value::Null, |sequence| json!(sequence));
        response["events"] = json!(events);
        Ok(response)
    }

    fn mirror_snapshot_readable(
        &self,
        principal: &str,
        destination: &str,
        source: &str,
        document: &str,
    ) -> Result<bool, Failure> {
        if !self.permitted_for(principal, tree(destination), destination, READ)? {
            return Ok(false);
        }
        let prefix = format!("urn:tixology:node:{}:", self.project);
        let graph = if source.starts_with(SCHEMA_PREFIX) {
            parse_graph(document)?
        } else {
            read_graph(document)?
        };
        let mut ids = BTreeSet::new();
        for triple in &graph {
            for (iri, _) in iris(triple.as_ref()) {
                if let Some(id) = iri.strip_prefix(&prefix) {
                    ids.insert(id);
                } else if iri.starts_with("urn:tixology:node:") {
                    return Ok(false);
                }
            }
        }
        for id in ids {
            let node = match self.load_node(id) {
                Ok(node) => node,
                Err(error) if error.status == 404 => return Ok(false),
                Err(error) => return Err(error),
            };
            if !self.permitted_for(principal, tree(&node.path), &node.path, READ)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn schema_snapshot(
        &self,
        binding: &Binding,
        scope: &str,
        name: &str,
        version: &str,
        turtle: &str,
    ) -> Result<Option<Snapshot>, Failure> {
        let source = format!("{SCHEMA_PREFIX}{}", json!([name, version]));
        if !self.mirror_snapshot_readable(&binding.publishing_actor, scope, &source, turtle)? {
            return Ok(None);
        }
        Ok(Some(Snapshot {
            destination: scope.to_owned(),
            source,
            version: 1,
            bytes: turtle.len() as i64,
            withdrawn: 0,
            inline_turtle: Some(turtle.to_owned()),
            staged_version: None,
        }))
    }

    pub(super) fn capture_schema_publication(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        turtle: &str,
    ) -> Result<(), Failure> {
        for binding in self.active_mirror_bindings(scope)? {
            if let Some(snapshot) = self.schema_snapshot(&binding, scope, name, version, turtle)? {
                self.append_mirror_changes(&binding, &[snapshot])?;
            }
        }
        Ok(())
    }

    fn capture_mirror_snapshot(
        &self,
        binding: &Binding,
        destination: &str,
        source: &str,
    ) -> Result<Option<Snapshot>, Failure> {
        if !self.permitted_for(
            &binding.publishing_actor,
            tree(destination),
            destination,
            READ,
        )? {
            return Ok(None);
        }
        let head = self
            .load_import_graph(destination, source)?
            .ok_or_else(Failure::internal)?;
        if !self.mirror_snapshot_readable(
            &binding.publishing_actor,
            destination,
            source,
            &head.document,
        )? {
            return Ok(None);
        }
        let staged = !self
            .query(
                "SELECT 1 FROM import_graphs WHERE destination=?1 AND source=?2 AND staged=1",
                &[json!(destination), json!(source)],
            )?
            .is_empty();
        Ok(Some(Snapshot {
            destination: destination.to_owned(),
            source: source.to_owned(),
            version: head.version,
            bytes: head.document.len() as i64,
            withdrawn: 0,
            inline_turtle: (!staged).then_some(head.document),
            staged_version: staged.then_some(head.version),
        }))
    }

    fn insert_mirror_event(
        &self,
        binding: &Binding,
        sequence: i64,
        operation: &str,
    ) -> Result<(), Failure> {
        let identity = json!([self.project, binding.scope, self.req.event_id, sequence]);
        let id = format!("{:x}", Sha256::digest(identity.to_string().as_bytes()));
        self.query(
            "INSERT INTO rdf_mirror_events(scope,sequence,event_id,operation) VALUES (?1,?2,?3,?4)",
            &[
                json!(binding.scope),
                json!(sequence),
                json!(id),
                json!(operation),
            ],
        )?;
        if delivery::installed(self.db)? {
            self.query(
                "UPDATE rdf_mirror_events SET accepted_by=?3 WHERE scope=?1 AND sequence=?2",
                &[
                    json!(binding.scope),
                    json!(sequence),
                    json!(self.req.principal),
                ],
            )?;
        }
        Ok(())
    }

    fn insert_mirror_snapshot(
        &self,
        scope: &str,
        sequence: i64,
        snapshot: &Snapshot,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO rdf_mirror_snapshots(scope,sequence,destination,source,version,inline_turtle,staged_version,bytes,withdrawn)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            &[
                json!(scope), json!(sequence), json!(snapshot.destination), json!(snapshot.source),
                json!(snapshot.version), json!(snapshot.inline_turtle), json!(snapshot.staged_version),
                json!(snapshot.bytes), json!(snapshot.withdrawn),
            ],
        )?;
        Ok(())
    }

    fn update_mirror_progress(
        &self,
        scope: &str,
        sequence: i64,
        bytes: i64,
        interrupted: bool,
    ) -> Result<(), Failure> {
        self.query(
            "UPDATE rdf_mirror_bindings SET last_sequence=?2,used_bytes=?3,interrupted=?4 WHERE scope=?1",
            &[json!(scope), json!(sequence), json!(bytes), json!(u8::from(interrupted))],
        )?;
        Ok(())
    }

    fn append_mirror_event(
        &self,
        binding: &Binding,
        operation: &str,
        snapshots: &[Snapshot],
    ) -> Result<(), Failure> {
        let charge = EVENT_CHARGE + snapshots.iter().map(Snapshot::charge).sum::<i64>();
        let bytes = binding.used_bytes + charge;
        if bytes > MAX_RETAINED_BYTES
            || (charge > MAX_DELIVERY_EVENT_BYTES && delivery::installed(self.db)?)
        {
            return self.update_mirror_progress(
                &binding.scope,
                binding.last_sequence,
                binding.used_bytes,
                true,
            );
        }
        let sequence = binding
            .last_sequence
            .checked_add(1)
            .ok_or_else(Failure::internal)?;
        self.insert_mirror_event(binding, sequence, operation)?;
        for snapshot in snapshots {
            self.insert_mirror_snapshot(&binding.scope, sequence, snapshot)?;
        }
        self.update_mirror_progress(&binding.scope, sequence, bytes, false)
    }

    fn active_mirror_bindings(&self, destination: &str) -> Result<Vec<Binding>, Failure> {
        if !matches!(tree(destination), "spec" | "history") || !has_mirror_schema(self.db)? {
            return Ok(Vec::new());
        }
        let mut active = Vec::new();
        for row in self.query(
            "SELECT * FROM rdf_mirror_bindings WHERE interrupted=0 AND substr(?1,1,length(scope))=scope ORDER BY scope",
            &[json!(destination)],
        )? {
            let binding: Binding = serde_json::from_value(row).map_err(|_| Failure::internal())?;
            if self.mirror_scope_authorized(&binding.publishing_actor, &binding.scope)? {
                active.push(binding);
            } else {
                self.update_mirror_progress(&binding.scope, binding.last_sequence, binding.used_bytes, true)?;
            }
        }
        Ok(active)
    }

    fn mirror_withdrawal(
        &self,
        binding: &Binding,
        destination: &str,
        source: &str,
    ) -> Result<Option<Snapshot>, Failure> {
        let latest = self.query(
            "SELECT operation, version, withdrawn FROM rdf_mirror_snapshots
             JOIN rdf_mirror_events USING (scope, sequence)
             WHERE scope=?1 AND destination=?2 AND source=?3
             ORDER BY sequence DESC LIMIT 1",
            &[json!(binding.scope), json!(destination), json!(source)],
        )?;
        let Some(row) = latest.first() else {
            return Ok(None);
        };
        if row["operation"] == "delete" || row["withdrawn"] == 1 {
            return Ok(None);
        }
        Ok(Some(Snapshot {
            destination: destination.to_owned(),
            source: source.to_owned(),
            version: row["version"].as_i64().ok_or_else(Failure::internal)?,
            bytes: 0,
            withdrawn: 1,
            inline_turtle: None,
            staged_version: None,
        }))
    }

    fn capture_mirror_change(
        &self,
        binding: &Binding,
        destination: &str,
        source: &str,
    ) -> Result<Option<Snapshot>, Failure> {
        match self.capture_mirror_snapshot(binding, destination, source)? {
            Some(snapshot) => Ok(Some(snapshot)),
            None => self.mirror_withdrawal(binding, destination, source),
        }
    }

    fn append_mirror_changes(
        &self,
        binding: &Binding,
        snapshots: &[Snapshot],
    ) -> Result<(), Failure> {
        let operation = if snapshots.iter().all(|snapshot| snapshot.withdrawn == 1) {
            "withdraw"
        } else {
            "upsert"
        };
        self.append_mirror_event(binding, operation, snapshots)
    }

    pub(super) fn capture_rdf_mirror_revision(
        &self,
        destination: &str,
        source: &str,
    ) -> Result<(), Failure> {
        for binding in self.active_mirror_bindings(destination)? {
            if let Some(snapshot) = self.capture_mirror_change(&binding, destination, source)? {
                self.append_mirror_changes(&binding, &[snapshot])?;
            }
        }
        Ok(())
    }

    pub(crate) fn capture_rdf_mirror_revisions(
        &self,
        changes: &[(String, String)],
    ) -> Result<(), Failure> {
        let mut captures: BTreeMap<String, (Binding, Vec<Snapshot>)> = BTreeMap::new();
        for (destination, source) in changes {
            for binding in self.active_mirror_bindings(destination)? {
                if let Some(snapshot) = self.capture_mirror_change(&binding, destination, source)? {
                    captures
                        .entry(binding.scope.clone())
                        .or_insert_with(|| (binding, Vec::new()))
                        .1
                        .push(snapshot);
                }
            }
        }
        for (binding, snapshots) in captures.into_values() {
            self.append_mirror_changes(&binding, &snapshots)?;
        }
        Ok(())
    }

    pub(crate) fn delete_rdf_source(&self) -> Result<Value, Failure> {
        let input: Delete = self.parse()?;
        validate_binding(&input.destination, &input.source)?;
        if tree(&input.destination) != "spec" {
            return Err(Failure::bad_request(
                "only specification sources can be deleted",
            ));
        }
        self.require_mirror_scope(&input.destination)?;
        self.require_mutation(&input.destination)?;
        let head = self
            .load_import_graph(&input.destination, &input.source)?
            .ok_or_else(not_found)?;
        self.require_unowned(&input.destination, &input.source)?;
        if head.version != input.expected_version {
            return Err(Failure::new(409, "RDF source version conflict"));
        }
        self.check_graph_terms(&read_graph(&head.document)?, &input.destination)?;
        let version = head.version.checked_add(1).ok_or_else(Failure::internal)?;
        let snapshot = Snapshot {
            destination: input.destination,
            source: input.source,
            version,
            bytes: 0,
            withdrawn: 0,
            inline_turtle: None,
            staged_version: None,
        };
        self.prune_rdf_head_history()?;
        self.supersede_rdf_publication(&snapshot.destination, &snapshot.source)?;
        self.query(
            "INSERT INTO rdf_mirror_deleted_heads(destination,source,version) VALUES (?1,?2,?3)
             ON CONFLICT(destination,source) DO UPDATE SET version=excluded.version",
            &[
                json!(snapshot.destination),
                json!(snapshot.source),
                json!(version),
            ],
        )?;
        self.query(
            "DELETE FROM import_graphs WHERE destination=?1 AND source=?2",
            &[json!(snapshot.destination), json!(snapshot.source)],
        )?;
        for binding in self.active_mirror_bindings(&snapshot.destination)? {
            if self.mirror_snapshot_readable(
                &binding.publishing_actor,
                &snapshot.destination,
                &snapshot.source,
                &head.document,
            )? {
                self.append_mirror_event(&binding, "delete", std::slice::from_ref(&snapshot))?;
            } else if let Some(withdrawal) =
                self.mirror_withdrawal(&binding, &snapshot.destination, &snapshot.source)?
            {
                self.append_mirror_changes(&binding, &[withdrawal])?;
            }
        }
        self.sweep_rdf_index()?;
        Ok(json!({"destination":snapshot.destination,"source":snapshot.source,"version":version}))
    }
}
