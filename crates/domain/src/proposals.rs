use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tixology::Node;

use crate::graph_check::edit;
use crate::{
    Db, Failure, Operation,
    authority::{APPROVE, READ, SUGGEST, WRITE, scoped_actions},
    finding_capture::Metadata as CaptureMetadata,
    forest::{DEFAULT_TASK_PRIORITY, StoredNode, UpdateNode, tree, validated},
    imports::{PreparedRdf, RdfEdit, validate_binding},
    ticket_fields, validate_id,
};

#[cfg(feature = "workflow-role-preview")]
mod staged_follow_up;

const MAX_GRAPH_EDITS: usize = 16;
const MAX_VERSION: i64 = 9_007_199_254_740_991;
const PAGE_SIZE: usize = 20;
const PAGE_BYTES: usize = 512 * 1024;
const MAX_BEFORE_BYTES: usize = 256 * 1024;
const MAX_SCOPE_BYTES: usize = 128 * 1024;
const MAX_DESCRIPTION_BYTES: usize = 16 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    DependencyEdit(edit::Suggestion),
    TicketEdit {
        target_id: String,
        expected_version: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(
            default,
            deserialize_with = "ticket_fields::deserialize_patch",
            skip_serializing_if = "Option::is_none"
        )]
        ticket_fields: Option<Map<String, Value>>,
    },
    FollowUp {
        parent_id: String,
        expected_version: i64,
        id: String,
        title: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(
            default,
            deserialize_with = "ticket_fields::deserialize_patch",
            skip_serializing_if = "Option::is_none"
        )]
        ticket_fields: Option<Map<String, Value>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        capture: Option<CaptureMetadata>,
    },
    OntologyEdit {
        edits: Vec<RdfEdit>,
    },
    OntologyPatch(Patch),
    StagedOntologyEdit {
        destination: String,
        source: String,
        expected_version: i64,
        after_digest: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    destination: String,
    source: String,
    expected_version: i64,
    add: String,
    retract: String,
}

#[derive(Default, Deserialize, Serialize, PartialEq)]
pub(crate) struct Scopes {
    pub(crate) change: BTreeSet<String>,
    pub(crate) read: BTreeSet<String>,
}

impl Scopes {
    fn check(&self, grants: &[(String, u8)], action: u8) -> bool {
        let permits = |path: &str, action| {
            grants
                .iter()
                .any(|(branch, actions)| path.starts_with(branch) && actions & action != 0)
        };
        self.read
            .union(&self.change)
            .all(|path| permits(path, READ))
            && self.change.iter().all(|path| permits(path, action))
    }

    pub(super) fn task(node: &StoredNode) -> Self {
        Self {
            change: BTreeSet::from([node.path.clone()]),
            read: BTreeSet::new(),
        }
    }
}

#[derive(Deserialize)]
struct Proposal {
    id: String,
    proposer: String,
    proposed_at: i64,
    change: String,
    before_change: String,
    scopes: String,
    outcome: String,
    reviewer: Option<String>,
    reviewed_at: Option<i64>,
    resulting_revisions: Option<String>,
    expires_at: Option<i64>,
}

impl Proposal {
    fn scopes(&self) -> Result<Scopes, Failure> {
        decode(&self.scopes)
    }

    fn response(&self, op: &Operation) -> Result<Value, Failure> {
        let now = op.req.now;
        let expired = self.outcome == "pending" && self.expires_at.is_some_and(|at| at <= now);
        let mut response = json!({
            "id": self.id,
            "proposer": self.proposer,
            "proposed_at": self.proposed_at,
            "change": decode::<Value>(&self.change)?,
            "before": decode::<Value>(&self.before_change)?,
            "outcome": if expired { "expired" } else { &self.outcome },
            "reviewer": self.reviewer,
            "reviewed_at": if expired { self.expires_at.map(|at| at * 1_000_000) } else { self.reviewed_at },
            "resulting_revisions": self.resulting_revisions.as_deref().map(decode::<Value>).transpose()?,
        });
        if let Some(expires_at) = self.expires_at {
            response["expires_at"] = json!(expires_at);
        }
        let pin = &response["resulting_revisions"][0]["schema"];
        if !pin.is_null() && !op.visible(pin)? {
            response["resulting_revisions"][0]["schema"] = Value::Null;
        }
        Ok(response)
    }
}

fn admissible(scopes: &Scopes, grants: &[(String, u8)], author: bool) -> bool {
    scopes.check(grants, APPROVE | WRITE) || (author && scopes.check(grants, SUGGEST))
}

fn task_document(text: &str) -> Result<Value, Failure> {
    let document: Value = decode(text)?;
    match document {
        Value::Null => Ok(json!({})),
        Value::Object(_) => Ok(document),
        _ => Err(Failure::bad_request(
            "task description requires an object document",
        )),
    }
}

fn patch_task_document(
    mut document: Value,
    description: Option<String>,
    ticket_fields: Option<Map<String, Value>>,
) -> Result<Value, Failure> {
    if let Some(patch) = ticket_fields {
        ticket_fields::validate_patch(&document, &patch)?;
        document
            .as_object_mut()
            .ok_or_else(Failure::internal)?
            .extend(patch);
    }
    if let Some(description) = description {
        document["description"] = json!(description);
    }
    Ok(document)
}

fn check_description(description: &str) -> Result<(), Failure> {
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(Failure::new(413, "proposal description exceeds 16 KiB"));
    }
    Ok(())
}

fn decode<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, Failure> {
    serde_json::from_str(json).map_err(|_| Failure::internal())
}

fn parse_row(row: Value) -> Result<Proposal, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

pub(crate) fn proposal_not_found() -> Failure {
    Failure::new(404, "proposal not found")
}

fn check_base(expected: i64, current: i64) -> Result<(), Failure> {
    if expected != current || expected >= MAX_VERSION {
        return Err(Failure::new(409, "proposal base revision conflict"));
    }
    Ok(())
}

fn child_of(parent: &StoredNode, id: &str, title: &str) -> Result<Node, Failure> {
    let node = Node {
        id: id.into(),
        path: format!("{}{id}/", parent.path),
        title: title.into(),
    };
    validated(&node)?;
    Ok(node)
}

impl Operation<'_> {
    fn load_proposal(&self, id: &str) -> Result<Proposal, Failure> {
        validate_id(id)?;
        self.query("SELECT * FROM proposals WHERE id = ?1", &[json!(id)])?
            .pop()
            .map(parse_row)
            .transpose()?
            .ok_or_else(proposal_not_found)
    }

    fn proposal_allowed(
        &self,
        scopes: &Scopes,
        principal: &str,
        action: u8,
    ) -> Result<bool, Failure> {
        Ok(scopes.check(&scoped_actions(self.db, self.req.now, principal)?, action))
    }

    fn visible_proposal(&self, proposal: &Proposal) -> Result<bool, Failure> {
        let grants = scoped_actions(self.db, self.req.now, &self.req.principal)?;
        let scopes = proposal.scopes()?;
        Ok(admissible(
            &scopes,
            &grants,
            proposal.proposer == self.req.principal,
        ))
    }

    pub(crate) fn require_staged_proposal_visibility(&self, id: &str) -> Result<(), Failure> {
        let proposal = self.load_proposal(id)?;
        if !self.visible_proposal(&proposal)?
            || proposal.expires_at.is_some_and(|at| at <= self.req.now)
        {
            return Err(proposal_not_found());
        }
        Ok(())
    }

    pub(super) fn inspect_proposal(&self, id: &str) -> Result<Value, Failure> {
        let proposal = self.load_proposal(id)?;
        if !self.visible_proposal(&proposal)? {
            return Err(proposal_not_found());
        }
        let mut response = proposal.response(self)?;
        if response["outcome"] == "pending"
            && let Some(report) =
                self.follow_up_duplicate_report(&decode(&proposal.change)?, true)?
        {
            response["duplicates"] = report;
        }
        Ok(response)
    }

    pub(super) fn list_proposals(&self, history: bool) -> Result<Value, Failure> {
        let grants = scoped_actions(self.db, self.req.now, &self.req.principal)?;
        let cursor = if let Some((_, query)) = self.req.route.split_once('?') {
            let id = query
                .strip_prefix("after=")
                .ok_or_else(|| Failure::bad_request("invalid proposal cursor"))?;
            let proposal = self.load_proposal(id)?;
            let scopes = proposal.scopes()?;
            let author = proposal.proposer == self.req.principal;
            let visible = if history {
                (proposal.outcome != "pending"
                    || proposal.expires_at.is_some_and(|at| at <= self.req.now))
                    && admissible(&scopes, &grants, author)
            } else {
                !author && scopes.check(&grants, APPROVE | WRITE)
            };
            if !visible {
                return Err(proposal_not_found());
            }
            (proposal.proposed_at, proposal.id)
        } else {
            (MAX_VERSION, String::new())
        };

        let allowed_actions = if history {
            SUGGEST | APPROVE | WRITE
        } else {
            APPROVE | WRITE
        };
        if !grants
            .iter()
            .any(|(_, actions)| actions & allowed_actions != 0)
        {
            return Ok(json!({"proposals":[],"next":null}));
        }
        let condition = if history {
            "(p.outcome != 'pending' OR p.expires_at<=?10)"
        } else {
            "p.outcome = 'pending' AND p.proposer != ?3
             AND coalesce(p.expires_at>?10,1)"
        };
        let rows = self.query(
            &format!(
                "WITH grants AS MATERIALIZED (
                    SELECT value ->> '$[0]' AS branch, value ->> '$[1]' AS actions
                    FROM json_each(?4)
                 )
                 SELECT p.id FROM proposals p
                 WHERE (p.proposed_at, p.id) < (?1, ?2) AND {condition}
                   AND NOT EXISTS (
                       SELECT 1 FROM (
                           SELECT value FROM json_each(p.scopes, '$.change')
                           UNION ALL
                           SELECT value FROM json_each(p.scopes, '$.read')
                       ) required
                       WHERE NOT EXISTS (
                           SELECT 1 FROM grants g WHERE (g.actions & ?9) != 0
                           AND substr(required.value, 1, length(g.branch)) = g.branch
                       )
                   )
                   AND (
                       NOT EXISTS (
                           SELECT 1 FROM json_each(p.scopes, '$.change') required
                           WHERE NOT EXISTS (
                               SELECT 1 FROM grants g WHERE (g.actions & ?6) != 0
                               AND substr(required.value, 1, length(g.branch)) = g.branch
                           )
                       )
                       OR (?5 AND p.proposer = ?3 AND NOT EXISTS (
                           SELECT 1 FROM json_each(p.scopes, '$.change') required
                           WHERE NOT EXISTS (
                               SELECT 1 FROM grants g WHERE (g.actions & ?7) != 0
                               AND substr(required.value, 1, length(g.branch)) = g.branch
                           )
                       ))
                   )
                 ORDER BY p.proposed_at DESC, p.id DESC LIMIT ?8"
            ),
            &[
                json!(cursor.0),
                json!(cursor.1),
                json!(self.req.principal),
                json!(json!(grants).to_string()),
                json!(history),
                json!(APPROVE | WRITE),
                json!(SUGGEST),
                json!(PAGE_SIZE + 1),
                json!(READ),
                json!(self.req.now),
            ],
        )?;
        let mut visible: Vec<Value> = Vec::new();
        let mut bytes = 0;
        for row in rows {
            let id = row["id"].as_str().ok_or_else(Failure::internal)?;
            let proposal = self.load_proposal(id)?;
            let size = proposal.change.len() + proposal.before_change.len();
            if visible.len() == PAGE_SIZE || (!visible.is_empty() && bytes + size > PAGE_BYTES) {
                return Ok(json!({"proposals":visible,"next":visible.last().unwrap()["id"]}));
            }
            bytes += size;
            visible.push(proposal.response(self)?);
        }
        Ok(json!({"proposals":visible,"next":null}))
    }

    pub(super) fn propose(&self) -> Result<Value, Failure> {
        let change: Change = self.parse()?;
        if matches!(
            &change,
            Change::FollowUp {
                capture: Some(_),
                ..
            }
        ) {
            return Err(Failure::bad_request(
                "finding provenance is set by task capture",
            ));
        }
        if let Change::OntologyPatch(patch) = &change {
            let (edit, graph, scopes) = self.resolve_patch(patch, true)?;
            self.require_suggestion(&scopes)?;
            let warning = self.check_rdf_write(&edit.destination, Some(&edit.content), true)?;
            let snapshot = |content: &str| json!([{"destination":edit.destination,"source":edit.source,"content":content}]);
            if snapshot(&edit.content).to_string().len() > MAX_BEFORE_BYTES {
                return Err(Failure::new(413, "patch result exceeds review limits"));
            }
            let before = snapshot(&graph.before);
            let mut response = self.insert_proposal(&json!(change), &scopes, &before, None)?;
            if let Some(warning) = warning {
                response["warnings"] = warning;
            }
            return Ok(response);
        }
        let (scopes, before) = self.prepare_proposal(&change)?;
        let duplicates = self.follow_up_duplicate_report(&change, false)?;
        let mut response = self.insert_proposal(&json!(change), &scopes, &before, None)?;
        if let Some(report) = duplicates {
            response["duplicates"] = report;
        }
        Ok(response)
    }

    fn follow_up_duplicate_report(
        &self,
        change: &Change,
        preview: bool,
    ) -> Result<Option<Value>, Failure> {
        let Change::FollowUp {
            parent_id,
            id,
            title,
            description,
            ticket_fields,
            capture,
            ..
        } = change
        else {
            return Ok(None);
        };
        let parent = match self.task_for_proposal(parent_id) {
            Ok(parent) => parent,
            // Inspection has already authorized access to the saved proposal.
            // The live parent can have a different path from its saved scope.
            Err(failure) if preview && failure.status == 404 => return Ok(None),
            Err(failure) => return Err(failure),
        };
        let child = child_of(&parent, id, title)?;
        let mut document =
            patch_task_document(json!({}), description.clone(), ticket_fields.clone())?;
        if let Some(capture) = capture {
            capture.document(&mut document);
        }
        self.check_proposed_duplicates(&child, &document, preview)
    }

    pub(super) fn captured_follow_up(
        &self,
        change: Value,
        preview: bool,
    ) -> Result<Value, Failure> {
        let change: Change = serde_json::from_value(change).map_err(|_| Failure::internal())?;
        let (scopes, before) = self.prepare_proposal(&change)?;
        if preview {
            return Ok(Value::Null);
        }
        self.consume_event()?;
        self.insert_proposal(&json!(change), &scopes, &before, None)
    }

    pub(crate) fn insert_proposal(
        &self,
        change: &Value,
        scopes: &Scopes,
        before: &Value,
        expires_at: Option<i64>,
    ) -> Result<Value, Failure> {
        let before = before.to_string();
        let scopes = json!(scopes).to_string();
        if before.len() > MAX_BEFORE_BYTES || scopes.len() > MAX_SCOPE_BYTES {
            return Err(Failure::new(413, "proposal exceeds review limits"));
        }
        let id = &format!("{:x}", Sha256::digest(self.req.event_id.as_bytes()));
        self.query(
            "INSERT INTO proposals (id, proposer, proposed_at, change, scopes, before_change, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[
                json!(id),
                json!(self.req.principal),
                json!(self.now_micros),
                json!(change.to_string()),
                json!(scopes),
                json!(before),
                json!(expires_at),
            ],
        )?;
        self.mark_proposal_dirty(id)?;
        self.load_proposal(id)?.response(self)
    }

    fn task_for_proposal(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(crate::forest::not_found());
        }
        Ok(node)
    }

    fn resolve_patch(
        &self,
        p: &Patch,
        submit: bool,
    ) -> Result<(RdfEdit, PreparedRdf, Scopes), Failure> {
        validate_binding(&p.destination, &p.source)?;
        if tree(&p.destination) != "spec" {
            return Err(Failure::bad_request("patch requires specification binding"));
        }
        if !self.permitted("spec", &p.destination, READ)? {
            return Err(proposal_not_found());
        }
        if submit && !self.permitted("spec", &p.destination, SUGGEST)? {
            return Err(Failure::forbidden());
        }
        let mut edit = RdfEdit {
            destination: p.destination.clone(),
            source: p.source.clone(),
            expected_version: p.expected_version,
            content: String::new(),
        };
        check_base(edit.expected_version, self.rdf_version(&edit)?)?;
        edit.content = self.patch_content(&edit, &p.add, &p.retract)?;
        let mut graph = self.prepare_rdf_edit(&edit)?;
        let scopes = Scopes {
            change: std::mem::take(&mut graph.review_paths),
            read: std::mem::take(&mut graph.read_paths),
        };
        Ok((edit, graph, scopes))
    }

    fn prepare_proposal(&self, change: &Change) -> Result<(Scopes, Value), Failure> {
        match change {
            Change::DependencyEdit(edit) => {
                let plan = edit.prepare(self, false)?;
                Ok((plan.scopes, plan.before))
            }
            Change::OntologyPatch(_) => unreachable!(),
            Change::StagedOntologyEdit { .. } => Err(Failure::bad_request(
                "staged ontology proposals must be submitted through an RDF upload",
            )),
            Change::TicketEdit {
                target_id,
                expected_version,
                title,
                description,
                ticket_fields,
            } => {
                let node = self.task_for_proposal(target_id)?;
                let scopes = Scopes::task(&node);
                self.require_suggestion(&scopes)?;
                self.require_original_document(&node.id)?;
                check_base(*expected_version, node.version)?;
                if title.is_none() && description.is_none() && ticket_fields.is_none() {
                    return Err(Failure::bad_request(
                        "ticket edit requires a title, description or ticket fields",
                    ));
                }
                let mut before = json!({});
                if let Some(title) = title {
                    validated(&Node {
                        id: node.id,
                        path: node.path.clone(),
                        title: title.clone(),
                    })?;
                    before["title"] = json!(node.title);
                }
                if let Some(description) = description {
                    check_description(description)?;
                    before["description"] = task_document(&node.document)?["description"].clone();
                }
                if let Some(patch) = ticket_fields {
                    let document = task_document(&node.document)?;
                    ticket_fields::validate_patch(&document, patch)?;
                    let field = tixology::execution_capabilities::REQUIREMENTS_FIELD;
                    if let Some(requirements) = patch.get(field)
                        && document.get(field) != Some(requirements)
                    {
                        self.validate_task_eligibility(&json!({field:requirements}))?;
                    }
                    if let Some(references) = patch.get(crate::secret_authoring::FIELD) {
                        let mut proposed = json!({crate::secret_authoring::FIELD:references});
                        self.author_secret_references(&node.path, &mut proposed, Some(&document))?;
                    }
                    let previous: Map<_, _> = patch
                        .keys()
                        .filter_map(|name| {
                            document
                                .get(name)
                                .map(|value| (name.clone(), value.clone()))
                        })
                        .collect();
                    before["ticket_fields"] = Value::Object(previous);
                }
                Ok((scopes, before))
            }
            Change::FollowUp {
                parent_id,
                expected_version,
                id,
                title,
                description,
                ticket_fields,
                capture,
            } => {
                let parent = self.task_for_proposal(parent_id)?;
                let mut scopes = Scopes::task(&parent);
                if let Some(source) = capture
                    .as_ref()
                    .and_then(|capture| capture.discovered_from.as_ref())
                {
                    scopes.read.insert(self.task_for_proposal(source)?.path);
                }
                self.require_suggestion(&scopes)?;
                check_base(*expected_version, parent.version)?;
                let child = child_of(&parent, id, title)?;
                if let Some(description) = description {
                    check_description(description)?;
                }
                if let Some(patch) = ticket_fields {
                    ticket_fields::validate_patch(&Value::Null, patch)?;
                    let field = tixology::execution_capabilities::REQUIREMENTS_FIELD;
                    if let Some(requirements) = patch.get(field) {
                        self.validate_task_eligibility(&json!({field:requirements}))?;
                    }
                    if let Some(references) = patch.get(crate::secret_authoring::FIELD) {
                        let mut proposed = json!({crate::secret_authoring::FIELD:references});
                        self.author_secret_references(&child.path, &mut proposed, None)?;
                    }
                }
                Ok((scopes, Value::Null))
            }
            Change::OntologyEdit { edits } => {
                if edits.is_empty() || edits.len() > MAX_GRAPH_EDITS {
                    return Err(Failure::bad_request(
                        "ontology proposal requires 1 to 16 RDF edits",
                    ));
                }
                let mut scopes = Scopes::default();
                let mut before = Vec::new();
                let mut before_bytes = 0;
                let mut bindings = BTreeSet::new();
                for edit in edits {
                    validate_binding(&edit.destination, &edit.source)?;
                    if tree(&edit.destination) != "spec"
                        || !bindings.insert((&edit.destination, &edit.source))
                    {
                        return Err(Failure::bad_request(
                            "RDF edits require distinct specification bindings",
                        ));
                    }
                    if !self.permitted("spec", &edit.destination, READ)? {
                        return Err(proposal_not_found());
                    }
                    if !self.permitted("spec", &edit.destination, SUGGEST)? {
                        return Err(Failure::forbidden());
                    }
                    check_base(edit.expected_version, self.rdf_version(edit)?)?;
                    self.require_unowned(&edit.destination, &edit.source)?;
                    let prepared = self.prepare_rdf_edit(edit)?;
                    before_bytes += prepared.before.len();
                    if before_bytes > MAX_BEFORE_BYTES {
                        return Err(Failure::new(413, "proposal exceeds review limits"));
                    }
                    before.push(json!({"destination":edit.destination,"source":edit.source,"content":prepared.before}));
                    scopes.change.extend(prepared.review_paths);
                    scopes.read.extend(prepared.read_paths);
                }
                self.require_suggestion(&scopes)?;
                Ok((scopes, json!(before)))
            }
        }
    }

    pub(crate) fn require_suggestion(&self, scopes: &Scopes) -> Result<(), Failure> {
        if !self.proposal_allowed(scopes, &self.req.principal, SUGGEST)? {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn check_vacant_child(&self, child: &Node) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 AS occupied FROM nodes WHERE id = ?1 OR path = ?2 LIMIT 1",
                &[json!(child.id), json!(child.path)],
            )?
            .is_empty()
        {
            return Err(Failure::new(409, "follow-up identity is unavailable"));
        }
        Ok(())
    }

    pub(super) fn review_proposal(&self, id: &str, action: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        let proposal = self.load_proposal(id)?;
        let scopes = proposal.scopes()?;
        if !self.proposal_allowed(&scopes, &self.req.principal, APPROVE | WRITE)? {
            return Err(proposal_not_found());
        }
        // Ordinary reviews accept either bit. Dependency edits need both,
        // independently checked before any decision or receipt replay.
        if decode::<Value>(&proposal.change)?["kind"] == "dependency_edit"
            && (!self.proposal_allowed(&scopes, &self.req.principal, APPROVE)?
                || !self.proposal_allowed(&scopes, &self.req.principal, WRITE)?)
        {
            return Err(Failure::forbidden());
        }
        if proposal.proposer == self.req.principal {
            return Err(Failure::forbidden());
        }
        if proposal.outcome == "expired"
            || (proposal.outcome == "pending"
                && proposal.expires_at.is_some_and(|at| at <= self.req.now))
        {
            return Err(Failure::new(409, "staged ontology proposal expired"));
        }
        if action == "advance" {
            if proposal.outcome != "pending" {
                return Err(Failure::new(409, "proposal already reviewed"));
            }
            if !self.proposal_allowed(&scopes, &proposal.proposer, SUGGEST)? {
                return Err(proposal_not_found());
            }
            self.check_staged_proposal_base(id)?;
            return Ok(json!({"validated": self.check_proposal_schema(id, true)?}));
        }
        let approve = action == "approve";
        if proposal.outcome != "pending" {
            let same_decision = (proposal.outcome == "rejected") != approve;
            if same_decision && proposal.reviewer.as_ref() == Some(&self.req.principal) {
                return proposal.response(self);
            }
            return Err(Failure::new(409, "proposal already reviewed"));
        }
        let mut revisions = None;
        let outcome = if !approve {
            "rejected"
        } else if !self.proposal_allowed(&scopes, &proposal.proposer, SUGGEST)? {
            "ineligible"
        } else {
            match self.plan_approval(id, decode(&proposal.change)?) {
                Ok(action) => {
                    revisions = Some(json!(self.apply_approval(action)?).to_string());
                    "approved"
                }
                Err(failure) if failure.status == 409 => "stale",
                Err(failure) => return Err(failure),
            }
        };
        let reviewed = self.save_proposal_review(id, outcome, revisions)?;
        self.mark_proposal_dirty(id)?;
        parse_row(reviewed)?.response(self)
    }

    fn save_proposal_review(
        &self,
        id: &str,
        outcome: &str,
        revisions: Option<String>,
    ) -> Result<Value, Failure> {
        self.query(
            "UPDATE proposals SET outcome = ?2, reviewer = ?3, reviewed_at = ?4, resulting_revisions = ?5
             WHERE id = ?1 AND outcome = 'pending' RETURNING *",
            &[json!(id), json!(outcome), json!(self.req.principal), json!(self.now_micros), json!(revisions)],
        )?
        .pop()
        .ok_or_else(|| Failure::new(409, "proposal already reviewed"))
    }

    fn mark_proposal_dirty(&self, id: &str) -> Result<(), Failure> {
        self.query(
            "INSERT INTO proposal_watch_dirty VALUES (?1) ON CONFLICT DO NOTHING",
            &[json!(id)],
        )?;
        Ok(())
    }

    fn plan_approval(&self, id: &str, change: Change) -> Result<Approval, Failure> {
        match change {
            Change::DependencyEdit(edit) => {
                let plan = edit.prepare(self, true)?;
                if plan.scopes != self.load_proposal(id)?.scopes()? {
                    return Err(Failure::new(409, "proposal scope changed"));
                }
                Ok(Approval::Dependencies(plan))
            }
            Change::OntologyPatch(patch) => {
                let (edit, graph, current) = self.resolve_patch(&patch, false)?;
                if current != self.load_proposal(id)?.scopes()? {
                    return Err(Failure::new(409, "proposal scope changed"));
                }
                self.check_rdf_write(&edit.destination, Some(&edit.content), false)?;
                Ok(Approval::Patch(edit, graph))
            }
            Change::StagedOntologyEdit { .. } => {
                self.check_staged_proposal_base(id)?;
                Ok(Approval::StagedRdf(id.to_owned()))
            }
            Change::TicketEdit {
                target_id,
                expected_version,
                title,
                description,
                ticket_fields,
            } => {
                let node = self.task_for_proposal(&target_id)?;
                self.require_original_document(&node.id)?;
                check_base(expected_version, node.version)?;
                let document = if description.is_some() || ticket_fields.is_some() {
                    Some(patch_task_document(
                        task_document(&node.document)?,
                        description,
                        ticket_fields,
                    )?)
                } else {
                    None
                };
                Ok(Approval::Edit(
                    node,
                    UpdateNode {
                        expected_version,
                        revision: None,
                        title,
                        document,
                        priority: None,
                        task_id: None,
                        lease_token: None,
                    },
                ))
            }
            Change::FollowUp {
                parent_id,
                expected_version,
                id,
                title,
                description,
                ticket_fields,
                capture,
            } => {
                let parent = self.task_for_proposal(&parent_id)?;
                check_base(expected_version, parent.version)?;
                let child = child_of(&parent, &id, &title)?;
                self.check_vacant_child(&child)?;
                let mut document = if description.is_some() || ticket_fields.is_some() {
                    patch_task_document(json!({}), description, ticket_fields)?
                } else {
                    Value::Null
                };
                let priority = if let Some(capture) = capture {
                    if document.is_null() {
                        document = json!({});
                    }
                    capture.document(&mut document);
                    capture.priority
                } else {
                    DEFAULT_TASK_PRIORITY
                };
                Ok(Approval::Create(child, document, priority))
            }
            Change::OntologyEdit { edits } => {
                let prepared = edits
                    .into_iter()
                    .map(|edit| {
                        check_base(edit.expected_version, self.rdf_version(&edit)?)?;
                        self.require_unowned(&edit.destination, &edit.source)?;
                        let graph = self.prepare_rdf_edit(&edit)?;
                        self.check_rdf_write(&edit.destination, Some(&edit.content), false)?;
                        Ok((edit, graph))
                    })
                    .collect::<Result<Vec<_>, Failure>>()?;
                Ok(Approval::Rdf(prepared))
            }
        }
    }

    fn apply_approval(&self, action: Approval) -> Result<Vec<Value>, Failure> {
        match action {
            Approval::Dependencies(plan) => Ok(vec![plan.apply(self)?]),
            Approval::Create(node, document, priority) => {
                let result = self.insert_validated_node(document, node, priority, None, None)?;
                Ok(vec![json!({"id":result["id"],"version":result["version"]})])
            }
            Approval::Edit(node, input) => {
                let id = node.id.clone();
                let result = self.write_validated_node(&id, input, node)?;
                Ok(vec![json!({"id":id,"version":result["version"]})])
            }
            Approval::StagedRdf(id) => Ok(vec![self.apply_staged_proposal(&id)?]),
            Approval::Patch(edit, graph) => {
                let mut output = self.apply_rdf_edit(&edit, graph)?;
                if edit.expected_version == 0 {
                    self.query(
                        "INSERT INTO rdf_local_sources VALUES (?1,?2)",
                        &[json!(edit.destination), json!(edit.source)],
                    )?;
                }
                output["sha256"] = json!(format!("{:x}", Sha256::digest(&edit.content)));
                output["schema"] = json!(
                    self.nearest(&edit.destination, false)?
                        .filter(|p| p["writes"] == true)
                );
                self.capture_rdf_mirror_revisions(&[(edit.destination, edit.source)])?;
                Ok(vec![output])
            }
            Approval::Rdf(graphs) => {
                let mut outputs = Vec::with_capacity(graphs.len());
                let mut changed = Vec::new();
                for (edit, graph) in graphs {
                    let output = self.apply_rdf_edit(&edit, graph)?;
                    if output["version"].as_i64() != Some(edit.expected_version) {
                        changed.push((edit.destination, edit.source));
                    }
                    outputs.push(output);
                }
                self.capture_rdf_mirror_revisions(&changed)?;
                Ok(outputs)
            }
        }
    }
}

enum Approval {
    Dependencies(edit::Plan),
    StagedRdf(String),
    Create(Node, Value, u8),
    Edit(StoredNode, UpdateNode),
    Patch(RdfEdit, PreparedRdf),
    Rdf(Vec<(RdfEdit, PreparedRdf)>),
}

pub(super) fn can_receive_proposal(
    db: &dyn Db,
    now: i64,
    principal: &str,
    id: &str,
) -> Result<bool, Failure> {
    let Some(row) = db
        .query(
            "SELECT proposer, scopes FROM proposals WHERE id = ?1 AND outcome = 'pending'
                AND coalesce(expires_at>?2,1)",
            &[json!(id), json!(now)],
        )
        .map_err(|_| Failure::internal())?
        .pop()
    else {
        return Ok(false);
    };
    let scopes: Scopes = decode(row["scopes"].as_str().ok_or_else(Failure::internal)?)?;
    Ok(row["proposer"] != principal
        && scopes.check(&scoped_actions(db, now, principal)?, APPROVE | WRITE))
}
