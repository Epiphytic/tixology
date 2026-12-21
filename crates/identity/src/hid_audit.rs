//! Offline verification of request signatures for a restricted HID operation.

use crate::client::id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Independently established project root and expected human principal.
pub struct RootPin<'a> {
    pub origin: &'a str,
    pub project: &'a str,
    pub grant_id: &'a str,
    pub branch: &'a str,
    pub actions: &'a [&'a str],
    pub expires_at: Option<i64>,
    pub delegable: bool,
    pub principal: &'a str,
    pub represented_human: &'a str,
}

/// Node ID and authoritative canonical path obtained from the target project.
pub struct EditTarget<'a> {
    pub node_id: &'a str,
    pub canonical_path: &'a str,
}

/// Exact request bytes and server-side receive time from a trusted capture path.
/// Never substitute a timestamp reported by the requesting device.
/// Store privately. The authorization header may still be accepted online.
pub struct RequestProof {
    pub authorization: String,
    pub body: String,
    pub observed_at: i64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedEditIntent {
    pub actor: String,
    pub represented_human: String,
    pub grant_ids: Vec<String>,
    pub grant_event_ids: Vec<String>,
    pub event_id: String,
    pub operation_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Target,
    Edit,
    Signature,
    Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TitleEdit {
    expected_version: u64,
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    id: String,
    parent_id: String,
    recipient: String,
    branch: String,
    actions: Vec<String>,
    tree: Option<String>,
    expires_at: Option<i64>,
    delegable: Option<bool>,
}

const TASK_ACTIONS: &[&str] = &[
    "read",
    "write",
    "claim",
    "suggest",
    "approve",
    "secrets-manage",
];

fn task_path(value: &str) -> bool {
    if value == "/task/" {
        return true;
    }
    value.len() <= 1024
        && value
            .strip_prefix("/task/")
            .and_then(|suffix| suffix.strip_suffix('/'))
            .is_some_and(|relative| {
                relative.split('/').all(|segment| {
                    !segment.is_empty()
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'-' | b'_')
                        })
                })
            })
}

fn check_signature(
    proof: &RequestProof,
    url: &url::Url,
    method: &str,
) -> Result<crate::Verified, Error> {
    crate::verify(
        &proof.authorization,
        url.as_str(),
        method,
        proof.body.as_bytes(),
        proof.observed_at,
    )
    .map_err(|_| Error::Signature)
}

/// Verifies only a PATCH of a task title against a pinned path and exact version.
/// A result proves signed intent and the presented lineage. It does not attest
/// server acceptance or the absence of revocation at the time of use.
pub fn verify_ticket_title_edit(
    root: &RootPin<'_>,
    target: &EditTarget<'_>,
    lineage: &[RequestProof],
    edit: &RequestProof,
) -> Result<VerifiedEditIntent, Error> {
    if !id(root.grant_id) || !id(target.node_id) || !task_path(target.canonical_path) {
        return Err(Error::Target);
    }
    if lineage.len() > 31 {
        return Err(Error::Grant);
    }
    if edit.body.len() > 65_536 {
        return Err(Error::Edit);
    }
    let change: TitleEdit = serde_json::from_str(&edit.body).map_err(|_| Error::Edit)?;
    if change.expected_version == 0 || change.title.trim().is_empty() {
        return Err(Error::Edit);
    }
    let url = crate::client::project_url(
        root.origin,
        root.project,
        &format!("/nodes/{}", target.node_id),
    )
    .map_err(|_| Error::Target)?;
    let grant_url = crate::client::project_url(root.origin, root.project, "/grants")
        .map_err(|_| Error::Target)?;
    let verified_edit = check_signature(edit, &url, "PATCH")?;
    let mut holder = root.principal.to_owned();
    if !task_path(root.branch)
        || root.actions.is_empty()
        || root.actions.iter().enumerate().any(|(index, action)| {
            !TASK_ACTIONS.contains(action) || root.actions[..index].contains(action)
        })
    {
        return Err(Error::Grant);
    }
    let mut actions = root
        .actions
        .iter()
        .map(|action| (*action).to_owned())
        .collect::<Vec<_>>();
    let mut can_delegate = root.delegable;
    let mut scope = root.branch.to_owned();
    let mut expiry = root.expires_at;
    let mut grant_ids = vec![root.grant_id.to_owned()];
    let mut grant_event_ids = Vec::with_capacity(lineage.len());
    let mut previous_observation = None;
    if lineage.is_empty() && holder != root.represented_human {
        return Err(Error::Grant);
    }
    for (index, proof) in lineage.iter().enumerate() {
        if proof.body.len() > 65_536 {
            return Err(Error::Grant);
        }
        let signed = check_signature(proof, &grant_url, "POST")?;
        let child: Grant = serde_json::from_str(&proof.body).map_err(|_| Error::Grant)?;
        let child_expiry = child.expires_at.or(expiry);
        if !can_delegate
            || signed.principal != holder
            || !id(&child.id)
            || grant_ids.contains(&child.id)
            || grant_ids.last() != Some(&child.parent_id)
            || !task_path(&child.branch)
            || !child.branch.starts_with(&scope)
            || child.tree.as_deref().is_some_and(|tree| tree != "task")
            || child.actions.is_empty()
            || child
                .actions
                .iter()
                .enumerate()
                .any(|(action_index, action)| {
                    !actions.contains(action) || child.actions[..action_index].contains(action)
                })
            || child_expiry.is_some_and(|until| proof.observed_at >= until)
            || expiry
                .zip(child_expiry)
                .is_some_and(|(parent, child)| child > parent)
            || previous_observation.is_some_and(|previous| proof.observed_at < previous)
            || proof.observed_at > edit.observed_at
            || (index == 0
                && root.principal != root.represented_human
                && child.recipient != root.represented_human)
        {
            return Err(Error::Grant);
        }
        expiry = child_expiry;
        holder = child.recipient;
        scope = child.branch;
        actions = child.actions;
        can_delegate = child.delegable.unwrap_or(true);
        grant_ids.push(child.id);
        grant_event_ids.push(signed.event_id);
        previous_observation = Some(proof.observed_at);
    }
    if verified_edit.principal != holder
        || !target.canonical_path.starts_with(&scope)
        || !actions.iter().any(|action| action == "write")
        || expiry.is_some_and(|until| edit.observed_at >= until)
    {
        return Err(Error::Grant);
    }
    let intent = serde_json::json!([
        "tix-hid-title-edit-v1",
        url.as_str(),
        target.canonical_path,
        holder,
        root.represented_human,
        grant_ids,
        edit.body
    ]);
    let operation_id = hex::encode(Sha256::digest(intent.to_string().as_bytes()));
    Ok(VerifiedEditIntent {
        actor: holder,
        represented_human: root.represented_human.to_owned(),
        grant_ids,
        grant_event_ids,
        event_id: verified_edit.event_id,
        operation_id,
    })
}
