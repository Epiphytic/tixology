//! Reviewed access decisions in the deployment authority transaction.
use super::*;
use crate::{actions::canonical_json, forest::not_found, iam_requests as iam};
use sha2::{Digest, Sha256};

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum Proof {
    Code(String),
    Link(String),
    RequestId(String),
}

impl Proof {
    fn handoff(&self) -> iam::Handoff<'_> {
        match self {
            Self::Code(value) => iam::Handoff::Code(value),
            Self::Link(value) => iam::Handoff::Link(value),
            Self::RequestId(value) => iam::Handoff::RequestId(value),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    parent_id: String,
    scope: String,
    permissions: Vec<String>,
    expires_at: i64,
    delegable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    proof: Proof,
    proposal: Option<Proposal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingPage {
    project: String,
    after: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Approved,
    Denied,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decide {
    operation_id: String,
    project: Option<String>,
    review_digest: String,
    decision: Outcome,
    proof: Option<Proof>,
    proposal: Option<Proposal>,
}

#[derive(Deserialize)]
struct Requested {
    principal: String,
    project: String,
    scope: String,
    permissions: Vec<String>,
    duration_seconds: i64,
    delegable: bool,
}

struct Ledger<'a> {
    operation: &'a Operation<'a>,
    origin: &'a str,
    generation: i64,
    cold: String,
}

struct Review {
    body: Value,
    grant: Option<DeploymentGrant>,
    parent: Option<Value>,
    can_deny: bool,
}

fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str, Failure> {
    value[field].as_str().ok_or_else(Failure::internal)
}

fn permission_names(mask: u8) -> Vec<&'static str> {
    crate::authority::ACTIONS
        .iter()
        .filter_map(|(name, bit)| (mask & bit != 0).then_some(*name))
        .collect()
}

pub(super) fn grant_view(grant: &DeploymentGrant) -> Value {
    json!({
        "id": grant.id, "parent_id": grant.parent_id, "generation": grant.generation,
        "issuer": grant.issuer, "recipient": grant.recipient, "project": grant.project,
        "scope": grant.branch, "permissions": grant.actions.map(permission_names),
        "expires_at": grant.expires_at, "delegable": grant.delegable != 0, "depth": grant.depth,
    })
}

pub(super) fn digest(value: &Value) -> Result<String, Failure> {
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_json(value)?.as_bytes())
    ))
}

impl Ledger<'_> {
    fn grants(&self, principal: &str, project: &str) -> Result<Vec<DeploymentGrant>, Failure> {
        self.operation
            .query(
                &format!(
                    "{LIVE_DEPLOYMENT} SELECT * FROM live WHERE recipient=?4
                AND (project IS NULL OR project=?2) ORDER BY id"
                ),
                &[
                    json!(self.generation),
                    json!(project),
                    json!(self.operation.req.now),
                    json!(principal),
                ],
            )?
            .into_iter()
            .map(decode)
            .collect()
    }

    fn preview(&self, proof: &Proof, proposal: Option<&Proposal>) -> Result<Review, Failure> {
        let op = self.operation;
        let request = iam::pending_handoff(op.db, self.origin, proof.handoff(), op.req.now)?;
        let requested: Requested =
            serde_json::from_value(request["request"].clone()).map_err(|_| Failure::internal())?;
        if iam_devices::same_owner(op, &op.req.principal, &requested.principal)?
            || revoked(op.db, &requested.principal)?
        {
            return Err(not_found());
        }
        let mask = action_mask(&requested.permissions)?;
        let parents: Vec<_> = self
            .grants(&op.req.principal, &requested.project)?
            .into_iter()
            .filter(|grant| eligible(grant, &requested, mask))
            .collect();
        if parents.is_empty() {
            return Err(not_found());
        }
        let access = self.grants(&requested.principal, &requested.project)?;
        let horizon = op.req.now.saturating_add(requested.duration_seconds);
        let tree_permissions = TREES
            .iter()
            .find_map(|(_, root, mask)| requested.scope.starts_with(root).then_some(*mask))
            .unwrap_or(0);
        let covered = access
            .iter()
            .filter(|grant| {
                grant
                    .branch
                    .as_ref()
                    .is_none_or(|scope| requested.scope.starts_with(scope))
                    && grant.expires_at.is_none_or(|expiry| expiry >= horizon)
                    && (!requested.delegable || grant.delegable != 0)
            })
            .fold(0, |mask, grant| {
                mask | grant.actions.unwrap_or(tree_permissions)
            });
        let mut body = json!({
            "request": request,
            "requester": requested.principal,
            "server_time": op.req.now,
            "current_access": access.iter().map(grant_view).collect::<Vec<_>>(),
            "requested_delta": {
                "scope": requested.scope,
                "permissions": permission_names(mask & !covered),
                "duration_seconds": requested.duration_seconds,
                "delegable": requested.delegable,
            },
            "eligible_parents": parents.iter().map(grant_view).collect::<Vec<_>>(),
        });
        let mut review = Review {
            body: Value::Null,
            grant: None,
            parent: None,
            can_deny: false,
        };
        if let Some(proposal) = proposal {
            let parent = parents
                .iter()
                .find(|grant| grant.id == proposal.parent_id)
                .ok_or_else(not_found)?;
            let actions = action_mask(&proposal.permissions)?;
            if !proposal.scope.starts_with(&requested.scope)
                || actions & mask != actions
                || proposal.expires_at > horizon
                || proposal.delegable && !requested.delegable
            {
                return Err(Failure::bad_request("proposal exceeds requested access"));
            }
            let input = GrantRequest {
                id: format!("{IAM_GRANT_PREFIX}{}", string(&request, "request_id")?),
                parent_id: proposal.parent_id.clone(),
                recipient: requested.principal,
                project: Some(requested.project),
                branch: Some(proposal.scope.clone()),
                actions: Some(proposal.permissions.clone()),
                expires_at: Some(proposal.expires_at),
                delegable: Some(proposal.delegable),
            };
            let actions = branch_actions(&input)?;
            let grant = delegate_grant(op, self.generation, &self.cold, input, actions).map_err(
                |error| {
                    if error.status == 403 {
                        not_found()
                    } else {
                        error
                    }
                },
            )?;
            review.can_deny = parent
                .branch
                .as_ref()
                .is_none_or(|scope| requested.scope.starts_with(scope))
                && parent.actions.is_none_or(|actions| actions & mask == mask);
            let proposed = grant_view(&grant);
            let parent = grant_view(parent);
            body["review_digest"] = json!(digest(&json!({
                "version": 1, "origin": self.origin, "actor": op.req.principal,
                "request_id": request["request_id"], "request_sha256": request["request_sha256"],
                "generation": self.generation, "parent": parent, "proposed_grant": proposed,
                "current_access": body["current_access"],
            }))?);
            body["proposed_grant"] = proposed;
            body["can_deny"] = json!(review.can_deny);
            review.parent = Some(parent);
            review.grant = Some(grant);
        }
        review.body = body;
        Ok(review)
    }

    fn decide(&self, input: Decide) -> Result<Reply, Failure> {
        let op = self.operation;
        validate_id(&input.operation_id)?;
        if let Some(project) = &input.project {
            validate_id(project)?;
        }
        let conflict = || Failure::new(409, "access review is unavailable or changed");
        let submitted_proposal = input
            .proposal
            .as_ref()
            .map(|proposal| canonical_json(&json!(proposal)))
            .transpose()?;
        let proof_sha256 = input.proof.as_ref().map(|proof| digest(&json!({
            "origin": self.origin, "actor": op.req.principal, "operation_id": input.operation_id,
            "proof": proof,
        }))).transpose()?;
        if let Some(row) = op
            .query(
                "SELECT decision,review_digest,proposal,proof_sha256,receipt,project FROM deployment_iam_decisions
             WHERE origin=?1 AND actor=?2 AND operation_id=?3",
                &[
                    json!(self.origin),
                    json!(op.req.principal),
                    json!(input.operation_id),
                ],
            )?
            .pop()
        {
            if row["review_digest"] != input.review_digest
                || row["decision"] != json!(input.decision)
                || input.project.as_deref().is_some_and(|project| row["project"] != project)
                || submitted_proposal.as_ref().is_some_and(|proposal| {
                    Some(proposal.as_str()) != row["proposal"].as_str()
                })
                || proof_sha256.as_ref().is_some_and(|hash| Some(hash.as_str()) != row["proof_sha256"].as_str())
            {
                return Err(conflict());
            }
            return Ok(Reply {
                status: 200,
                body: serde_json::from_str(string(&row, "receipt")?)
                    .map_err(|_| Failure::internal())?,
            });
        }
        let proof = input.proof.as_ref().ok_or_else(conflict)?;
        let proposal = input.proposal.as_ref().ok_or_else(conflict)?;
        let review = self.preview(proof, Some(proposal)).map_err(|error| {
            if error.status == 404 {
                conflict()
            } else {
                error
            }
        })?;
        if review.body["review_digest"] != input.review_digest
            || input
                .project
                .as_deref()
                .is_some_and(|project| review.body["request"]["request"]["project"] != project)
        {
            return Err(conflict());
        }
        if input.decision == Outcome::Denied && !review.can_deny {
            return Err(Failure::forbidden());
        }
        let mut grant = review.grant.ok_or_else(Failure::internal)?;
        let request = &review.body["request"];
        op.consume_event()?;
        let approved = input.decision == Outcome::Approved;
        let outcome = iam::record_decision(
            op.db,
            self.origin,
            proof.handoff(),
            &op.req.principal,
            string(request, "request_sha256")?,
            if approved {
                iam::Decision::Approved
            } else {
                iam::Decision::Denied
            },
            op.req.now,
        )?;
        if approved {
            insert(op.db, &mut grant, op.req.now)?;
        }
        let receipt = json!({
            "request": outcome, "review_digest": input.review_digest,
            "operation_id": input.operation_id, "decision": input.decision,
            "grant": approved.then(|| grant_view(&grant)),
        });
        op.query(
            "INSERT INTO deployment_iam_decisions
             (origin,actor,operation_id,request_id,event_id,decision,review_digest,proposal,
              generation,parent_id,grant_id,recipient,project,scope,at,parent_snapshot,receipt,proof_sha256)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            &[
                json!(self.origin),
                json!(op.req.principal),
                json!(input.operation_id),
                request["request_id"].clone(),
                json!(op.req.event_id),
                json!(input.decision),
                json!(input.review_digest),
                json!(submitted_proposal.ok_or_else(Failure::internal)?),
                json!(self.generation),
                json!(proposal.parent_id),
                json!(approved.then_some(grant.id)),
                json!(grant.recipient),
                json!(grant.project),
                json!(grant.branch),
                json!(op.req.now),
                json!(canonical_json(
                    &review.parent.ok_or_else(Failure::internal)?
                )?),
                json!(canonical_json(&receipt)?),
                json!(proof_sha256.ok_or_else(Failure::internal)?),
            ],
        )?;
        Ok(Reply {
            status: 201,
            body: receipt,
        })
    }

    fn pending(&self, input: PendingPage) -> Result<Value, Failure> {
        const PAGE_SIZE: usize = 32;
        let op = self.operation;
        validate_id(&input.project)?;
        if input
            .after
            .as_ref()
            .is_some_and(|id| !iam::hex_lower(id, 48))
        {
            return Err(Failure::bad_request("invalid pending cursor"));
        }
        let parents: Vec<_> = self
            .grants(&op.req.principal, &input.project)?
            .into_iter()
            .filter(|grant| grant.delegable != 0 && grant.depth < MAX_DEPTH)
            .collect();
        if parents.is_empty() {
            return Err(not_found());
        }
        let rows = op.query(
            "SELECT request_id,request_sha256,document,state,created_at,expires_at,decided_at,principal
             FROM deployment_iam_requests WHERE origin=?1 AND project=?2 AND state='pending'
             AND request_id>?3 AND expires_at>?4
             AND coalesce((SELECT owner FROM deployment_devices WHERE device=principal),principal)
                 <>coalesce((SELECT owner FROM deployment_devices WHERE device=?5),?5)
             ORDER BY request_id LIMIT ?6",
            &[json!(self.origin), json!(input.project), json!(input.after.unwrap_or_default()),
              json!(op.req.now), json!(op.req.principal), json!(iam::PROJECT_PENDING_LIMIT)],
        )?;
        let mut requests = Vec::new();
        for row in rows {
            let pending = iam::response(&row, op.req.now, false)?;
            let requested: Requested = serde_json::from_value(pending["request"].clone())
                .map_err(|_| Failure::internal())?;
            let mask = action_mask(&requested.permissions)?;
            if parents
                .iter()
                .any(|grant| eligible(grant, &requested, mask))
                && !revoked(op.db, &requested.principal)?
            {
                if requests.len() == PAGE_SIZE {
                    let cursor = requests.last().map(|row: &Value| row["request_id"].clone());
                    return Ok(json!({ "requests": requests, "next_after": cursor }));
                }
                requests.push(pending);
            }
        }
        Ok(json!({ "requests": requests, "next_after": null }))
    }

    fn effective(&self, request_id: &str) -> Result<Value, Failure> {
        let op = self.operation;
        let owner = op.query(
            "SELECT project FROM deployment_iam_requests WHERE origin=?1 AND request_id=?2 AND principal=?3",
            &[json!(self.origin), json!(request_id), json!(op.req.principal)],
        )?.pop().ok_or_else(not_found)?;
        let grant = op
            .query(
                "SELECT grant_id FROM deployment_iam_decisions
             WHERE request_id=?1 AND generation=?2 AND decision='approved'",
                &[json!(request_id), json!(self.generation)],
            )?
            .pop();
        let live = if let Some(grant) = grant {
            let id = string(&grant, "grant_id")?;
            self.grants(&op.req.principal, string(&owner, "project")?)?
                .iter()
                .find(|grant| grant.id == id)
                .map(grant_view)
        } else {
            None
        };
        Ok(json!({ "grant": live }))
    }
}

fn eligible(grant: &DeploymentGrant, requested: &Requested, mask: u8) -> bool {
    grant.delegable != 0
        && grant.depth < MAX_DEPTH
        && grant.branch.as_ref().is_none_or(|scope| {
            scope.starts_with(&requested.scope) || requested.scope.starts_with(scope)
        })
        && grant.actions.is_none_or(|actions| actions & mask != 0)
}

pub(crate) fn dispatch(op: &Operation<'_>, origin: &str, path: &[&str]) -> Result<Reply, Failure> {
    let anchor = op
        .query(
            "SELECT generation,principal FROM deployment_anchors ORDER BY generation DESC LIMIT 1",
            &[],
        )?
        .pop()
        .ok_or_else(not_found)?;
    let ledger = Ledger {
        operation: op,
        origin,
        generation: number(&anchor, "generation")?,
        cold: string(&anchor, "principal")?.to_owned(),
    };
    match (op.req.method.as_str(), path) {
        ("POST", ["", "requests", "preview"]) => {
            let input: Preview = op.parse()?;
            let review = ledger.preview(&input.proof, input.proposal.as_ref())?;
            Ok(Reply {
                status: 200,
                body: review.body,
            })
        }
        ("POST", ["", "requests", "decisions"]) => ledger.decide(op.parse()?),
        ("POST", ["", "requests", "pending"]) => Ok(Reply {
            status: 200,
            body: ledger.pending(op.parse()?)?,
        }),
        ("GET", ["", "requests", id, "effective"]) if op.req.body.is_empty() => Ok(Reply {
            status: 200,
            body: ledger.effective(id)?,
        }),
        _ => Err(not_found()),
    }
}
