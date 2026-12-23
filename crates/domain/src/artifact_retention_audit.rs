//! Signed audit and notice decisions. These observations do not authorize deletion.
use std::{collections::BTreeSet, future::Future};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation, Reply, Request,
    artifact_links::Step,
    artifact_reference_attestation::{Attestation, Family},
    workspace_artifacts, workspace_retention,
};

const DAY: i64 = 86_400;
const GRACE: i64 = 7 * DAY;
const MAX_HOLDS: usize = 128;
const MAX_PROJECTS: usize = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hold {
    artifact: String,
    destination: String,
    key: String,
    state: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkProof {
    artifact: String,
    key: String,
    node_version: i64,
    link_version: i64,
    finished_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectProof {
    revision: Vec<Value>,
    observations: Attestation,
    links: Vec<LinkProof>,
    limited: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    policy_revision: i64,
    revision: Vec<Value>,
    family: Family,
    holds: Vec<Hold>,
    blockers: BTreeSet<String>,
    deadline: Option<i64>,
    finished_days: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Blocked,
    WaitingForDeadline,
    Notice,
    GraceElapsed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    status: Status,
    blockers: BTreeSet<String>,
    projected_deadline: Option<i64>,
    notice_at: Option<i64>,
    grace_at: Option<i64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    snapshot: String,
    fingerprint: String,
    blockers: BTreeSet<String>,
    deadline: Option<i64>,
}

pub enum AuditStep {
    Project(Step),
    Chat {
        project: String,
        artifact: String,
    },
    ChatFence {
        project: String,
        artifacts: Vec<String>,
        operation: String,
        action: String,
    },
}

fn unavailable() -> Failure {
    Failure::new(503, "artifact retention audit unavailable")
}

fn parse<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| unavailable())
}

fn hash(value: &impl Serialize) -> Result<String, Failure> {
    let raw = serde_json::to_vec(value).map_err(|_| Failure::internal())?;
    Ok(hex::encode(Sha256::digest(raw)))
}

pub fn route<'a>(method: &str, route: &'a str) -> Option<&'a str> {
    if method != "POST" {
        return None;
    }
    let (id, action) = route
        .strip_prefix("/artifact-retention/")?
        .split_once('/')?;
    (matches!(action, "audit" | "collect" | "recover") && workspace_artifacts::id_valid(id))
        .then_some(id)
}

fn project(project: &str, path: String, body: Vec<u8>) -> AuditStep {
    AuditStep::Project(Step {
        project: project.into(),
        method: "POST",
        route: path,
        body,
    })
}

pub async fn coordinate<F, Fut>(
    req: &Request,
    source: &str,
    mut dispatch: F,
) -> Result<Reply, Failure>
where
    F: FnMut(AuditStep) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let id = route(&req.method, &req.route).ok_or_else(unavailable)?;
    if req.route.ends_with("/collect") {
        return collect(req, source, id, &mut dispatch).await;
    }
    if req.route.ends_with("/recover") {
        return recover(source, id, &req.body, &mut dispatch).await;
    }
    let baseline: Snapshot = parse(
        dispatch(project(
            source,
            format!("/_artifact-links/audit-source/{id}"),
            req.body.clone(),
        ))
        .await?
        .body,
    )?;
    let commit = inspect(source, &baseline, None, &mut dispatch).await?;
    dispatch(project(
        source,
        format!("/_artifact-links/audit-commit/{id}"),
        encode(&commit)?,
    ))
    .await
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(value).map_err(|_| Failure::internal())
}

async fn inspect<F, Fut>(
    source: &str,
    baseline: &Snapshot,
    collection: Option<&str>,
    dispatch: &mut F,
) -> Result<Commit, Failure>
where
    F: FnMut(AuditStep) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let mut blockers = baseline.blockers.clone();
    let mut deadline = baseline.deadline;
    let mut witnessed = Vec::new();

    let mut projects: BTreeSet<&str> = baseline
        .holds
        .iter()
        .map(|hold| hold.destination.as_str())
        .collect();
    projects.insert(source);
    if projects.len() > MAX_PROJECTS {
        blockers.insert("unavailable_inventory".into());
    }
    for destination in projects.into_iter().take(MAX_PROJECTS) {
        let step = if let Some(operation) = collection {
            let payload = json!({"family":baseline.family,"operation":operation});
            project(
                destination,
                "/_artifact-links/collect-attest".into(),
                encode(&payload)?,
            )
        } else {
            project(
                destination,
                "/_artifact-links/audit-destination".into(),
                encode(&baseline.family)?,
            )
        };
        let proof: ProjectProof = match dispatch(step).await.and_then(|reply| parse(reply.body)) {
            Ok(proof) => proof,
            Err(_) => {
                blockers.insert("unavailable_inventory".into());
                continue;
            }
        };
        let observation = &proof.observations;
        for (present, label) in [
            (proof.limited, "unavailable_inventory"),
            (observation.unfinished_ticket, "unfinished_ticket"),
            (observation.active_graph, "graph_reference"),
            (observation.pending_reference, "pending_reference"),
            (observation.non_task_reference, "non_task_reference"),
        ] {
            if present {
                blockers.insert(label.into());
            }
        }
        if let (Some(current), Some(finished)) = (deadline.as_mut(), observation.latest_finished_at)
        {
            *current =
                (*current).max(finished.saturating_add(baseline.finished_days.saturating_mul(DAY)));
        }
        for hold in baseline
            .holds
            .iter()
            .filter(|hold| hold.destination == destination)
        {
            if hold.state != "confirmed"
                || !proof
                    .links
                    .iter()
                    .any(|link| link.artifact == hold.artifact && link.key == hold.key)
            {
                blockers.insert("unmatched_source_hold".into());
            }
        }
        witnessed.push(json!({"destination":destination,"proof":proof}));
    }
    for artifact in &baseline.family.artifacts {
        match dispatch(AuditStep::Chat {
            project: source.into(),
            artifact: artifact.clone(),
        })
        .await
        .and_then(|reply| {
            parse::<crate::iam_conversation_attachments::SourceObservation>(reply.body)
        }) {
            Ok(observation) => {
                if observation.protected {
                    blockers.insert("chat_reference".into());
                }
                witnessed.push(json!({"artifact":artifact,"chat":observation}));
            }
            Err(_) => {
                blockers.insert("unavailable_inventory".into());
            }
        }
    }
    let snapshot = hash(baseline)?;
    Ok(Commit {
        fingerprint: hash(
            &json!({"snapshot":snapshot,"observations":witnessed,"deadline":deadline}),
        )?,
        snapshot,
        blockers,
        deadline,
    })
}

fn epoch(op: &Operation<'_>) -> Result<i64, Failure> {
    op.query(
        "SELECT revision FROM artifact_retention_audit_epoch WHERE singleton=1",
        &[],
    )?
    .pop()
    .and_then(|row| row["revision"].as_i64())
    .ok_or_else(unavailable)
}

fn family_epoch(
    op: &Operation<'_>,
    family: &Family,
    include_local: bool,
) -> Result<Vec<Value>, Failure> {
    op.query(
        "SELECT source_project,artifact,revision FROM artifact_retention_reference_epochs
            WHERE (source_project=?1 OR (?2=1 AND source_project=''))
              AND artifact IN (SELECT value FROM json_each(?3))
            ORDER BY source_project,artifact",
        &[
            json!(family.source_project),
            json!(i64::from(include_local)),
            json!(json!(family.artifacts).to_string()),
        ],
    )
}

fn snapshot(op: &Operation<'_>, id: &str, locked: bool) -> Result<Snapshot, Failure> {
    op.require_project_administrator()?;
    let scan = if locked {
        workspace_retention::scan_storage(op, id)?
    } else {
        workspace_retention::destination_scan(op, id)?
    }
    .body;
    let catalog: Vec<String> = parse(scan["family"].clone())?;
    let artifacts: Vec<String> = if catalog.is_empty() {
        catalog
    } else {
        op.query(
            "WITH RECURSIVE family(id) AS (
                  SELECT ?1 UNION SELECT edge.id FROM workspace_retirement_derivatives edge
                  JOIN family ON edge.source=family.id
                ) SELECT id FROM family ORDER BY id LIMIT 129",
            &[json!(id)],
        )?
        .into_iter()
        .map(|row| parse(row["id"].clone()))
        .collect::<Result<_, _>>()?
    };
    let mut blockers: BTreeSet<String> = parse::<Vec<String>>(scan["report"]["blockers"].clone())?
        .into_iter()
        .filter(|reason| !matches!(reason.as_str(), "source_hold" | "unverified_inventory"))
        .collect();
    if scan["limited"] == true || artifacts.is_empty() || artifacts.len() > 128 {
        blockers.insert("unavailable_inventory".into());
    }
    let family = Family {
        source_project: op.project.into(),
        artifacts,
    };
    let args = [json!(json!(family.artifacts).to_string())];
    if !op
        .query(
            "SELECT 1 FROM workspace_transcription_jobs WHERE state IN ('queued','retry','running')
        AND source_id IN (SELECT value FROM json_each(?1))
            AND NOT (state='running' AND attempts>=3 AND lease_until IS NOT NULL AND lease_until<=?2)
            LIMIT 1",
            &[args[0].clone(),json!(op.req.now)],
        )?
        .is_empty()
    {
        blockers.insert("active_transcription".into());
    }
    let mut holds = op.query(
        "SELECT artifact,destination,key,state FROM artifact_source_holds
         WHERE artifact IN (SELECT value FROM json_each(?1)) AND state!='released'
         ORDER BY destination,artifact,key LIMIT 129",
        &args,
    )?;
    if holds.len() > MAX_HOLDS {
        blockers.insert("unavailable_inventory".into());
        holds.truncate(MAX_HOLDS);
    }
    if !op
        .query(
            "SELECT 1 FROM build_evidence e WHERE e.id IN (SELECT value FROM json_each(?1))
            AND (e.kind!='upload' OR NOT EXISTS (
                SELECT 1 FROM ticket_ci_receipts c JOIN ticket_ci_runs r ON r.run_id=c.run_id
                JOIN ticket_ci_requests q ON q.request_id=r.request_id
                JOIN artifact_reference_ticket_completion t ON t.id=q.task_id
                WHERE c.run_id=e.run_id AND t.finished_at>0)) LIMIT 1",
            &args,
        )?
        .is_empty()
    {
        blockers.insert("build_evidence".into());
    }
    Ok(Snapshot {
        policy_revision: epoch(op)?,
        revision: family_epoch(op, &family, true)?,
        family,
        holds: parse(json!(holds))?,
        blockers,
        deadline: scan["report"]["projected_deadline"].as_i64(),
        finished_days: scan["report"]["policy"]["finished_days"]
            .as_i64()
            .unwrap_or(0),
    })
}

pub(super) fn source(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    op.parse::<Empty>()?;
    Ok(Reply {
        status: 200,
        body: json!(snapshot(op, id, false)?),
    })
}

pub(super) fn destination(op: &Operation<'_>, family: &Family) -> Result<Reply, Failure> {
    let observations = parse(crate::artifact_reference_attestation::attest(op, family)?.body)?;
    let args = [
        json!(family.source_project),
        json!(json!(family.artifacts).to_string()),
    ];
    let rows = op.query(
        "SELECT l.node,l.id,l.artifact,n.version AS node_version,l.node_version AS link_version,t.finished_at
            FROM artifact_links l JOIN nodes n ON n.id=l.node
            JOIN artifact_reference_ticket_completion t ON t.id=l.node
            WHERE l.source_project=?1 AND l.artifact IN (SELECT value FROM json_each(?2))
                AND l.detached=0 AND t.finished_at>0
            ORDER BY l.node,l.id LIMIT 129",
        &args,
    )?;
    let limited = rows.len() > MAX_HOLDS;
    let mut links = Vec::new();
    for row in rows.into_iter().take(MAX_HOLDS) {
        let field = |name: &str| row[name].as_str().ok_or_else(unavailable);
        links.push(LinkProof {
            artifact: field("artifact")?.into(),
            key: crate::artifact_links::retention_hold_key(field("node")?, field("id")?),
            node_version: row["node_version"]
                .as_i64()
                .filter(|value| *value > 0)
                .ok_or_else(unavailable)?,
            link_version: row["link_version"]
                .as_i64()
                .filter(|value| *value > 0)
                .ok_or_else(unavailable)?,
            finished_at: row["finished_at"]
                .as_i64()
                .filter(|value| *value <= op.req.now)
                .ok_or_else(unavailable)?,
        });
    }
    Ok(Reply {
        status: 200,
        body: json!(ProjectProof {
            revision: family_epoch(op, family, false)?,
            observations,
            links,
            limited
        }),
    })
}

pub(super) fn commit(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let audit: Commit = op.parse()?;
    let snapshot = snapshot(op, id, false)?;
    if hash(&snapshot)? != audit.snapshot
        || !snapshot.blockers.is_subset(&audit.blockers)
        || audit.deadline.is_some() != snapshot.deadline.is_some()
        || audit.deadline < snapshot.deadline
    {
        return Err(Failure::new(409, "artifact reference inventory changed"));
    }
    op.consume_event()?;
    let now = op.req.now;
    let mut result = Decision {
        status: Status::Blocked,
        blockers: audit.blockers,
        projected_deadline: audit.deadline.map(|deadline| {
            crate::artifact_reference_attestation::public_remote_deadline(deadline, 0)
        }),
        notice_at: None,
        grace_at: None,
    };
    if !result.blockers.is_empty() || audit.deadline.is_none_or(|deadline| deadline > now) {
        op.query(
            "DELETE FROM artifact_retention_notices WHERE artifact=?1",
            &[json!(id)],
        )?;
        if result.blockers.is_empty() {
            result.status = Status::WaitingForDeadline;
        }
    } else {
        let row=op.query(
            "INSERT INTO artifact_retention_notices VALUES (?1,?2,?3)
             ON CONFLICT(artifact) DO UPDATE SET fingerprint=excluded.fingerprint,
               noticed_at=CASE WHEN fingerprint=excluded.fingerprint THEN noticed_at ELSE excluded.noticed_at END
             RETURNING noticed_at",
            &[json!(id),json!(audit.fingerprint),json!(now)]
        )?.pop().ok_or_else(Failure::internal)?;
        let notice = row["noticed_at"].as_i64().ok_or_else(Failure::internal)?;
        let grace = notice.saturating_add(GRACE);
        result.notice_at = Some(notice);
        result.grace_at = Some(grace);
        result.status = if grace <= now {
            Status::GraceElapsed
        } else {
            Status::Notice
        };
    }
    let body = json!(result);
    op.query(
        "INSERT INTO artifact_retention_audits VALUES (?1,?2,?3,?4,?5)",
        &[
            json!(op.req.event_id),
            json!(id),
            json!(now),
            json!(op.req.principal),
            json!(body.to_string()),
        ],
    )?;
    Ok(Reply { status: 200, body })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Collection {
    operation: String,
}

#[derive(Deserialize, Serialize)]
struct ExpiredSeal {
    operation: String,
    family: Vec<String>,
    destinations: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct SealRecovery {
    operation: String,
    expired: String,
}

#[derive(Deserialize, Serialize)]
struct ReferenceFence {
    family: Family,
    operation: String,
}

#[derive(Deserialize, Serialize)]
struct CollectionCommit {
    operation: String,
    attestation: Commit,
}

async fn collect<F, Fut>(
    req: &Request,
    source: &str,
    id: &str,
    dispatch: &mut F,
) -> Result<Reply, Failure>
where
    F: FnMut(AuditStep) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let request: Collection = serde_json::from_slice(&req.body)
        .map_err(|_| Failure::bad_request("invalid collection request"))?;
    let started = dispatch(project(
        source,
        format!("/_artifact-links/collect-begin/{id}"),
        encode(&request)?,
    ))
    .await?;
    if matches!(started.body["status"].as_str(), Some("retired" | "expired")) {
        let artifacts: Vec<String> = parse(started.body["family"].clone())?;
        let destinations: Vec<String> = parse(started.body["destinations"].clone())?;
        release_project_fences(
            source,
            &artifacts,
            &request.operation,
            destinations.iter().map(String::as_str),
            dispatch,
        )
        .await;
        if started.body["status"] == "retired" {
            return Ok(Reply {
                status: 200,
                body: json!({"status":"retired","operation":request.operation}),
            });
        }
        dispatch(AuditStep::ChatFence {
            project: source.into(),
            artifacts,
            operation: request.operation.clone(),
            action: "release".into(),
        })
        .await?;
        return Err(collection_blocked());
    }
    let source_expires = started.body["expires_at"]
        .as_i64()
        .ok_or_else(unavailable)?;
    let baseline: Snapshot = parse(started.body["snapshot"].clone())?;
    let chat = |action: &str| AuditStep::ChatFence {
        project: source.into(),
        artifacts: baseline.family.artifacts.clone(),
        operation: request.operation.clone(),
        action: action.into(),
    };
    let mut destinations: BTreeSet<&str> = baseline
        .holds
        .iter()
        .map(|hold| hold.destination.as_str())
        .collect();
    destinations.insert(source);
    let outcome = async {
        let expired: Vec<ExpiredSeal> = parse(started.body["expired_seals"].clone())?;
        for seal in expired {
            dispatch(AuditStep::ChatFence {
                project: source.into(),
                artifacts: seal.family.clone(),
                operation: seal.operation.clone(),
                action: "release".into(),
            })
            .await?;
            release_project_fences(
                source,
                &seal.family,
                &seal.operation,
                seal.destinations.iter().map(String::as_str),
                dispatch,
            )
            .await;
            dispatch(project(
                source,
                format!("/_artifact-links/collect-recovered/{id}"),
                encode(&SealRecovery {
                    operation: request.operation.clone(),
                    expired: seal.operation,
                })?,
            ))
            .await?;
        }
        if started.body["more_expired_seals"] == true {
            return Err(collection_blocked());
        }
        if destinations.len() > MAX_PROJECTS || baseline.family.artifacts.is_empty() {
            return Err(collection_blocked());
        }
        let fence = ReferenceFence {
            family: Family {
                source_project: source.into(),
                artifacts: baseline.family.artifacts.clone(),
            },
            operation: request.operation.clone(),
        };
        for destination in destinations.iter().copied() {
            let proof = dispatch(project(
                destination,
                "/_artifact-links/collect-fence".into(),
                encode(&fence)?,
            ))
            .await?;
            if proof.body["expires_at"]
                .as_i64()
                .is_none_or(|expiry| expiry < source_expires.saturating_add(30))
            {
                return Err(collection_blocked());
            }
        }
        dispatch(chat("seal")).await?;
        let first = inspect(source, &baseline, Some(&request.operation), dispatch).await?;
        let second = inspect(source, &baseline, Some(&request.operation), dispatch).await?;
        if !first.blockers.is_empty()
            || !second.blockers.is_empty()
            || first.fingerprint != second.fingerprint
        {
            return Err(collection_blocked());
        }
        let commit = CollectionCommit {
            operation: request.operation.clone(),
            attestation: second,
        };
        dispatch(project(
            source,
            format!("/_artifact-links/collect-commit/{id}"),
            encode(&commit)?,
        ))
        .await
    }
    .await;
    let mut release_projects = outcome.is_ok();
    if outcome.is_err() {
        let cancelled = dispatch(project(
            source,
            format!("/_artifact-links/collect-abort/{id}"),
            encode(&request)?,
        ))
        .await;
        if cancelled.is_ok_and(|reply| reply.body["status"] == "cancelled") {
            release_projects = true;
            let _ = dispatch(chat("release")).await;
        }
    }
    if release_projects {
        release_project_fences(
            source,
            &baseline.family.artifacts,
            &request.operation,
            destinations.into_iter(),
            dispatch,
        )
        .await;
    }
    outcome
}

async fn release_project_fences<'a, F, Fut>(
    source: &str,
    artifacts: &[String],
    operation: &str,
    destinations: impl Iterator<Item = &'a str>,
    dispatch: &mut F,
) where
    F: FnMut(AuditStep) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let payload =
        json!({"family":{"source_project":source,"artifacts":artifacts},"operation":operation});
    if let Ok(body) = encode(&payload) {
        for destination in destinations.take(MAX_PROJECTS) {
            let _ = dispatch(project(
                destination,
                "/_artifact-links/collect-unfence".into(),
                body.clone(),
            ))
            .await;
        }
    }
}

pub(super) fn unfence_collection(op: &Operation<'_>, fence: &Value) -> Result<Reply, Failure> {
    let fence: ReferenceFence = parse(fence.clone())?;
    op.query(
        "DELETE FROM workspace_collection_reference_fences
        WHERE source_project=?1 AND operation=?2 AND artifact IN (SELECT value FROM json_each(?3))",
        &[
            json!(fence.family.source_project),
            json!(fence.operation),
            json!(json!(fence.family.artifacts).to_string()),
        ],
    )?;
    Ok(Reply {
        status: 200,
        body: json!({}),
    })
}

fn collection_blocked() -> Failure {
    Failure::new(409, "artifact retirement eligibility changed")
}

fn check_notice(op: &Operation<'_>, id: &str, fingerprint: Option<&str>) -> Result<(), Failure> {
    if op
        .query(
            "SELECT 1 FROM artifact_retention_notices
         WHERE artifact=?1 AND noticed_at<=?2 AND (?3 IS NULL OR fingerprint=?3)",
            &[
                json!(id),
                json!(op.req.now.saturating_sub(GRACE)),
                json!(fingerprint),
            ],
        )?
        .is_empty()
    {
        return Err(collection_blocked());
    }
    Ok(())
}

pub(super) fn begin_collection(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let req: Collection = op.parse()?;
    op.require_project_administrator()?;
    if let Some(row) = op
        .query(
            "SELECT c.root,c.actor,c.family,c.destinations,r.retired_at,r.expires_at FROM workspace_collection_receipts c
        LEFT JOIN workspace_retirements r USING(operation) WHERE c.operation=?1",
            &[json!(req.operation)],
        )?
        .pop()
    {
        if row["root"] != id {
            return Err(collection_blocked());
        }
        if !row["retired_at"].is_null() {
            if row["actor"] != op.req.principal {
                return Err(collection_blocked());
            }
            return Ok(Reply {
                status: 200,
                body: json!({"status":"retired","operation":req.operation,
                    "family":parse::<Vec<String>>(serde_json::from_str(row["family"].as_str().ok_or_else(Failure::internal)?).map_err(|_| Failure::internal())?)?,
                    "destinations":serde_json::from_str::<Vec<String>>(row["destinations"].as_str().ok_or_else(Failure::internal)?).map_err(|_|Failure::internal())?}),
            });
        }
        if row["expires_at"].as_i64().is_none_or(|expires| expires<=op.req.now) {
            crate::workspace_retirement::cancel(op.db,id,&req.operation)?;
            let family: Vec<String> = serde_json::from_str(row["family"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
            let destinations:Vec<String>=serde_json::from_str(row["destinations"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_|Failure::internal())?;
            return Ok(Reply {status:200,body:json!({"status":"expired","family":family,"destinations":destinations})});
        }
        if row["actor"] != op.req.principal {
            return Err(collection_blocked());
        }
    }
    check_notice(op, id, None)?;
    crate::workspace_retirement::begin(op.db, id, &req.operation, op.req.now)?;
    let facts = snapshot(op, id, true)?;
    if !facts.blockers.is_empty() {
        return Err(collection_blocked());
    }
    let members = op.query(
        "SELECT artifact FROM workspace_retirement_members WHERE operation=?1 ORDER BY artifact",
        &[json!(req.operation)],
    )?;
    if members.iter().map(|row| row["artifact"].as_str()).ne(facts
        .family
        .artifacts
        .iter()
        .map(|id| Some(id.as_str())))
    {
        return Err(collection_blocked());
    }
    let destinations: BTreeSet<&str> = facts
        .holds
        .iter()
        .map(|hold| hold.destination.as_str())
        .chain([op.project])
        .collect();
    op.query("INSERT INTO workspace_collection_receipts (operation,root,actor,family,destinations) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(operation) DO NOTHING",
        &[json!(req.operation),json!(id),json!(op.req.principal),json!(json!(facts.family.artifacts).to_string()),json!(json!(destinations).to_string())])?;
    let expiry = op
        .query(
            "SELECT expires_at FROM workspace_retirements WHERE operation=?1",
            &[json!(req.operation)],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
    let (seals, more) = expired_seals(op, id, Some(&req.operation))?;
    Ok(Reply {
        status: 200,
        body: json!({"snapshot":facts,"expires_at":expiry["expires_at"],
            "expired_seals":seals,"more_expired_seals":more}),
    })
}

fn expired_seals(
    op: &Operation<'_>,
    id: &str,
    exclude: Option<&str>,
) -> Result<(Vec<ExpiredSeal>, bool), Failure> {
    let rows=op.query("SELECT c.operation,c.family,c.destinations FROM workspace_collection_receipts c
        WHERE c.root=?1 AND (?2 IS NULL OR c.operation<>?2) AND c.committed_at IS NULL AND c.seal_released_at IS NULL
          AND EXISTS (SELECT 1 FROM workspace_retirement_closed_leases l WHERE l.operation=c.operation)
          AND NOT EXISTS (SELECT 1 FROM workspace_retirements r WHERE r.operation=c.operation)
        ORDER BY c.operation LIMIT 17",
        &[json!(id),json!(exclude)])?;
    let more = rows.len() > 16;
    let seals = rows
        .into_iter()
        .take(16)
        .map(|row| {
            Ok(ExpiredSeal {
                operation: row["operation"]
                    .as_str()
                    .ok_or_else(Failure::internal)?
                    .into(),
                family: serde_json::from_str(row["family"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?,
                destinations: serde_json::from_str(
                    row["destinations"].as_str().ok_or_else(Failure::internal)?,
                )
                .map_err(|_| Failure::internal())?,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    Ok((seals, more))
}

async fn recover<F, Fut>(
    source: &str,
    id: &str,
    body: &[u8],
    dispatch: &mut F,
) -> Result<Reply, Failure>
where
    F: FnMut(AuditStep) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let batch = dispatch(project(
        source,
        format!("/_artifact-links/recovery-begin/{id}"),
        body.to_vec(),
    ))
    .await?
    .body;
    let seals: Vec<ExpiredSeal> = parse(batch["expired_seals"].clone())?;
    let mut reconciled = 0;
    let mut failed = 0;
    for seal in seals {
        if dispatch(AuditStep::ChatFence {
            project: source.into(),
            artifacts: seal.family.clone(),
            operation: seal.operation.clone(),
            action: "release".into(),
        })
        .await
        .is_err()
        {
            failed += 1;
            continue;
        }
        release_project_fences(
            source,
            &seal.family,
            &seal.operation,
            seal.destinations.iter().map(String::as_str),
            dispatch,
        )
        .await;
        let mark = dispatch(project(
            source,
            format!("/_artifact-links/recovery-mark/{id}"),
            encode(&Collection {
                operation: seal.operation,
            })?,
        ))
        .await;
        if mark.is_ok() {
            reconciled += 1;
        } else {
            failed += 1;
        }
    }
    Ok(Reply {
        status: 200,
        body: json!({"reconciled":reconciled,"failed":failed,"more":batch["more"]}),
    })
}

pub(super) fn begin_recovery(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    op.parse::<Empty>()?;
    op.require_project_administrator()?;
    op.consume_event()?;
    op.query(
        "DELETE FROM workspace_retirements WHERE root=?1 AND retired_at IS NULL AND expires_at<=?2",
        &[json!(id), json!(op.req.now)],
    )?;
    let (seals, more) = expired_seals(op, id, None)?;
    op.query(
        "INSERT INTO artifact_retention_audits VALUES (?1,?2,?3,?4,?5)",
        &[
            json!(op.req.event_id),
            json!(id),
            json!(op.req.now),
            json!(op.req.principal),
            json!(json!({"status":"recovery_requested","count":seals.len()}).to_string()),
        ],
    )?;
    Ok(Reply {
        status: 200,
        body: json!({"expired_seals":seals,"more":more}),
    })
}

pub(super) fn mark_recovery(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let repair: Collection = op.parse()?;
    op.require_project_administrator()?;
    // The original signed recovery event must have admitted this exact root.
    if op
        .query(
            "SELECT 1 FROM artifact_retention_audits WHERE event=?1 AND artifact=?2
        AND actor=?3 AND json_extract(decision,'$.status')='recovery_requested'",
            &[json!(op.req.event_id), json!(id), json!(op.req.principal)],
        )?
        .is_empty()
    {
        return Err(collection_blocked());
    }
    if op.query("UPDATE workspace_collection_receipts SET seal_released_at=coalesce(seal_released_at,?3)
        WHERE operation=?1 AND root=?2 AND committed_at IS NULL
          AND EXISTS (SELECT 1 FROM workspace_retirement_closed_leases WHERE operation=?1)
          AND NOT EXISTS (SELECT 1 FROM workspace_retirements WHERE operation=?1) RETURNING operation",
        &[json!(repair.operation),json!(id),json!(op.req.now)])?.is_empty() {
        return Err(collection_blocked());
    }
    Ok(Reply {
        status: 200,
        body: json!({}),
    })
}

pub(super) fn recovered_collection(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let recovery: SealRecovery = op.parse()?;
    collection_actor(op, id, &recovery.operation)?;
    if recovery.expired == recovery.operation
        || op
            .query(
                "SELECT 1 FROM workspace_retirements WHERE operation=?1 AND root=?2
          AND retired_at IS NULL AND expires_at>?3",
                &[json!(recovery.operation), json!(id), json!(op.req.now)],
            )?
            .is_empty()
    {
        return Err(collection_blocked());
    }
    op.query(
        "UPDATE workspace_collection_receipts SET seal_released_at=?3
        WHERE operation=?1 AND root=?2 AND committed_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM workspace_retirements WHERE operation=?1)",
        &[json!(recovery.expired), json!(id), json!(op.req.now)],
    )?;
    Ok(Reply {
        status: 200,
        body: json!({}),
    })
}

pub(super) fn fence_collection(op: &Operation<'_>, fence: &Value) -> Result<Reply, Failure> {
    let fence: ReferenceFence = parse(fence.clone())?;
    let _ = crate::artifact_reference_attestation::attest(op, &fence.family)?;
    let ids = json!(json!(fence.family.artifacts).to_string());
    let expires_at = op.req.now.saturating_add(180);
    op.query(
        "INSERT INTO workspace_collection_reference_fences
         SELECT ?1,value,?2,?3 FROM json_each(?4) WHERE 1
         ON CONFLICT(source_project,artifact) DO UPDATE SET operation=excluded.operation,expires_at=excluded.expires_at
         WHERE operation=excluded.operation OR expires_at<=?5",
        &[json!(fence.family.source_project),json!(fence.operation),json!(expires_at),ids.clone(),json!(op.req.now)])?;
    let row = op
        .query(
            "SELECT count(*) AS n FROM workspace_collection_reference_fences
        WHERE source_project=?1 AND operation=?2 AND artifact IN (SELECT value FROM json_each(?3))",
            &[
                json!(fence.family.source_project),
                json!(fence.operation),
                ids,
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
    if row["n"] != fence.family.artifacts.len() {
        return Err(collection_blocked());
    }
    Ok(Reply {
        status: 200,
        body: json!({"expires_at":expires_at}),
    })
}

pub(super) fn attest_collection(op: &Operation<'_>, fence: &Value) -> Result<Reply, Failure> {
    let fence: ReferenceFence = parse(fence.clone())?;
    let row = op
        .query(
            "SELECT count(*) AS n FROM workspace_collection_reference_fences
        WHERE source_project=?1 AND operation=?2 AND expires_at>?3
         AND artifact IN (SELECT value FROM json_each(?4))",
            &[
                json!(fence.family.source_project),
                json!(fence.operation),
                json!(op.req.now),
                json!(json!(fence.family.artifacts).to_string()),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
    if row["n"] != fence.family.artifacts.len() {
        return Err(collection_blocked());
    }
    destination(op, &fence.family)
}

pub(super) fn finish_collection(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let commit: CollectionCommit = op.parse()?;
    collection_actor(op, id, &commit.operation)?;
    let facts = snapshot(op, id, true)?;
    check_notice(op, id, Some(&commit.attestation.fingerprint))?;
    if hash(&facts)? != commit.attestation.snapshot
        || !commit.attestation.blockers.is_empty()
        || !facts.blockers.is_empty()
        || commit
            .attestation
            .deadline
            .is_none_or(|deadline| deadline > op.req.now)
    {
        return Err(collection_blocked());
    }
    op.consume_event()?;
    op.query("UPDATE workspace_collection_receipts SET retirement_event=?2,fingerprint=?3,committed_at=?4
        WHERE operation=?1",
        &[json!(commit.operation),json!(op.req.event_id),json!(commit.attestation.fingerprint),json!(op.req.now)])?;
    crate::workspace_retirement::retire(op.db, id, &commit.operation, op.req.now)?;
    Ok(Reply {
        status: 200,
        body: json!({"status":"retired","operation":commit.operation}),
    })
}

fn collection_actor(op: &Operation<'_>, id: &str, operation: &str) -> Result<(), Failure> {
    op.require_project_administrator()?;
    if op.query("SELECT 1 FROM workspace_collection_receipts WHERE operation=?1 AND root=?2 AND actor=?3",
        &[json!(operation),json!(id),json!(op.req.principal)])?.is_empty() {
        return Err(collection_blocked());
    }
    Ok(())
}

pub(super) fn abort_collection(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let req: Collection = op.parse()?;
    collection_actor(op, id, &req.operation)?;
    crate::workspace_retirement::cancel(op.db, id, &req.operation)?;
    if !op
        .query(
            "SELECT 1 FROM workspace_retirements WHERE operation=?1",
            &[json!(req.operation)],
        )?
        .is_empty()
    {
        return Err(collection_blocked());
    }
    Ok(Reply {
        status: 200,
        body: json!({"status":"cancelled"}),
    })
}

#[cfg(test)]
mod collection_tests {
    #[test]
    fn chat_seal_rejects_read_only_publication_until_own_release() {
        let db = crate::authority::rdf_validation_tests::Sqlite(
            rusqlite::Connection::open_in_memory().unwrap(),
        );
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        db.0.execute(
            "INSERT INTO deployment_conversations
           (key,id,origin,generation,human,agent,expires_at,retention_seconds)
           VALUES ('thread','thread','https://example.invalid',1,'owner','agent',500,60)",
            [],
        )
        .unwrap();
        let artifact = "a".repeat(32);
        let operation = "b".repeat(32);
        let family = [artifact.clone()];
        let fence = crate::iam_conversation_attachments::retirement_fence;
        let insert = || {
            db.0.execute(
                "INSERT INTO deployment_conversation_attachments
           (conversation,id,source_project,artifact,owner,retained)
           VALUES ('thread','ref','source',?1,'owner',0)",
                [&artifact],
            )
        };
        fence(&db, "source", &family, &operation, "seal").unwrap();
        assert!(insert().is_err());
        fence(&db, "source", &family, &"c".repeat(32), "release").unwrap();
        assert!(insert().is_err());
        fence(&db, "source", &family, &operation, "release").unwrap();
        let newer = "d".repeat(32);
        fence(&db, "source", &family, &newer, "seal").unwrap();
        fence(&db, "source", &family, &newer, "release").unwrap();
        assert!(insert().is_ok());
        assert!(fence(&db, "source", &family, &operation, "seal").is_err());
    }

    #[test]
    fn destination_fence_blocks_epoch_write_for_only_the_locked_family() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(concat!(
            "CREATE TABLE artifact_retention_reference_epochs(source_project TEXT,artifact TEXT,
               revision INT,PRIMARY KEY(source_project,artifact));
             CREATE TABLE workspace_transcription_jobs(source_id TEXT,state TEXT);",
            include_str!("../../../migrations/0161_workspace_collection.sql"),
            "INSERT INTO workspace_collection_reference_fences
               VALUES ('source','file','op',unixepoch()+180);",
        ))
        .unwrap();
        let change = |artifact: &str| {
            db.execute(
                "INSERT INTO artifact_retention_reference_epochs VALUES ('source',?1,1)
             ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1",
                [artifact],
            )
        };
        assert!(change("file").is_err());
        assert!(change("unrelated").is_ok());
        db.execute(
            "UPDATE workspace_collection_reference_fences SET expires_at=unixepoch()",
            [],
        )
        .unwrap();
        assert!(change("file").is_ok());
    }
}
