use std::{
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::http::Method;
use url::Url;

use crate::{CliError, Credentials, Request, unknown_outcome, validate_id};

use super::{HttpExchange, Recovery, Transient, observe_http};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    RetainedWork,
    LostReply(&'static str),
}

pub(super) fn recover(
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    recovery: &mut Recovery,
    exchange: &mut HttpExchange<'_>,
    cause: Cause,
) -> Option<Result<Value, CliError>> {
    let id = request
        .route
        .strip_prefix("/proposals/")?
        .strip_suffix("/approve")?;
    if request.method != Method::POST
        || request.body.as_ref().is_some_and(|body| !body.is_empty())
        || validate_id(id).is_err()
        || Instant::now() >= recovery.deadline()
    {
        return None;
    }
    let project = url.path().strip_prefix("/projects/")?.split('/').next()?;
    let principal = credentials.working_principal(project).ok()?;
    let mut flow = Approval {
        request,
        url,
        credentials,
        recovery,
        exchange,
        id,
        route: format!("/proposals/{id}"),
        principal,
        waiting: false,
        recheck: None,
    };
    let reason = match cause {
        Cause::RetainedWork => "retained_work",
        Cause::LostReply(reason) => reason,
    };
    flow.recovery.event(reason, "retry");
    let observed = flow.resolve(cause);
    flow.recovery.event(
        reason,
        if observed.is_some() {
            "recovered"
        } else {
            "unresolved"
        },
    );
    Some(observed.ok_or_else(|| {
        if let Some(error) = flow.recheck {
            error
        } else if flow.waiting && (interrupted() || Instant::now() >= flow.recovery.deadline()) {
            pending(id)
        } else {
            unresolved(id)
        }
    }))
}

fn unresolved(id: &str) -> CliError {
    unknown_outcome(format!(
        "Approval for proposal {id} could not be verified. Run tix approvals show {id} and check the target and reviewed version before attempting another approval."
    ))
}

fn pending(id: &str) -> CliError {
    unknown_outcome(format!(
        "Approval for proposal {id} was last observed pending. Run tix approvals show {id} to check the decision. When retained work finishes, rerun tix approve {id} if the proposal remains pending and the reviewed version still matches."
    ))
}

fn interrupted() -> bool {
    #[cfg(not(test))]
    return crate::session::SignalHandler::interrupted();
    #[cfg(test)]
    false
}

fn wait_for_approval(delay: Duration) {
    let deadline = Instant::now() + delay;
    while !interrupted() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

struct Approval<'a, 'transport> {
    request: &'a Request,
    url: &'a Url,
    credentials: &'a Credentials,
    recovery: &'a mut Recovery,
    exchange: &'a mut HttpExchange<'transport>,
    id: &'a str,
    route: String,
    principal: String,
    waiting: bool,
    recheck: Option<CliError>,
}

impl Approval<'_, '_> {
    fn read(&mut self, route: &str) -> Option<Value> {
        observe_http(
            self.request,
            self.url,
            route,
            self.credentials,
            self.recovery,
            self.exchange,
        )
    }

    fn proposal(&mut self) -> Option<Value> {
        let route = self.route.clone();
        let proposal = self.read(&route)?;
        // Authorization for this exact non-author GET requires review scope.
        if proposal["id"] != self.id
            || proposal["proposer"]
                .as_str()
                .is_none_or(|proposer| proposer.is_empty() || proposer == self.principal)
        {
            self.waiting = false;
            return None;
        }
        Some(proposal)
    }

    fn resolve(&mut self, cause: Cause) -> Option<Value> {
        let mut proposal = self.proposal()?;
        let digest = intent_digest(&proposal)?;
        let ticket = TicketEdit::parse(&proposal["change"]);
        if proposal["outcome"] != "pending" {
            return confirm(proposal, &self.principal, ticket.as_ref());
        }
        if matches!(cause, Cause::LostReply(_)) {
            // An ambiguous first transmission is reconciled by signed read.
            // Only an explicit retained-work rejection authorizes a retry.
            return None;
        }
        let ticket = ticket?;
        #[cfg(not(test))]
        let _signals = crate::session::SignalHandler::install().ok()?;
        self.waiting = true;
        let status_route = format!("/tasks/{}/status", ticket.id);
        let node_route = format!("/nodes/{}", ticket.id);
        loop {
            if interrupted() {
                return None;
            }
            let status = self.read(&status_route)?;
            let node = self.read(&node_route)?;
            if status["id"] != ticket.id
                || node["id"] != ticket.id
                || node["version"] != ticket.base
            {
                self.waiting = false;
                return None;
            }
            match status["status"].as_str() {
                Some("completed") => break,
                Some("claimed" | "open") => {}
                _ => {
                    self.waiting = false;
                    return None;
                }
            }
            if !self.recovery.pause_with(
                &Transient {
                    reason: "retained_work",
                    retry_after: Duration::ZERO,
                    not_sent: true,
                    error: unresolved(self.id),
                },
                wait_for_approval,
            ) || interrupted()
            {
                return None;
            }
            proposal = self.proposal()?;
            if intent_digest(&proposal) != Some(digest) {
                self.waiting = false;
                return None;
            }
            if proposal["outcome"] != "pending" {
                self.waiting = false;
                return confirm(proposal, &self.principal, Some(&ticket));
            }
        }
        // Recheck the exact proposal and scope immediately before the sole
        // retry. The server atomically rechecks authorization and node version.
        proposal = self.proposal()?;
        if intent_digest(&proposal) != Some(digest) {
            self.waiting = false;
            return None;
        }
        if proposal["outcome"] != "pending" {
            self.waiting = false;
            return confirm(proposal, &self.principal, Some(&ticket));
        }
        let deadline = self.recovery.deadline();
        if interrupted() || Instant::now() >= deadline {
            return None;
        }
        self.waiting = false;
        if let Ok(response) = (self.exchange)(self.request, self.url, Some(deadline), true)
            && response.status() == 428
            && let Err(super::AttemptFailure::Terminal { error, .. }) =
                super::http_result(self.request, response, self.credentials)
            && error.1.is::<super::SchemaRecheck>()
        {
            self.recheck = Some(error);
        }
        let receipt = self.proposal()?;
        if intent_digest(&receipt)? != digest {
            return None;
        }
        confirm(receipt, &self.principal, Some(&ticket))
    }
}

struct TicketEdit {
    id: String,
    base: u64,
}

impl TicketEdit {
    fn parse(change: &Value) -> Option<Self> {
        if change["kind"] != "ticket_edit" {
            return None;
        }
        let id = change["target_id"].as_str()?;
        validate_id(id).ok()?;
        let base = change["expected_version"].as_u64()?;
        if !(1..9_007_199_254_740_991).contains(&base) {
            return None;
        }
        Some(Self {
            id: id.to_owned(),
            base,
        })
    }
}

fn intent_digest(proposal: &Value) -> Option<[u8; 32]> {
    let fields = ["id", "proposer", "proposed_at", "change", "before"];
    let values = fields
        .map(|field| proposal.get(field))
        .into_iter()
        .collect::<Option<Vec<_>>>()?;
    Some(Sha256::digest(serde_json::to_vec(&values).ok()?).into())
}

fn confirm(proposal: Value, principal: &str, ticket: Option<&TicketEdit>) -> Option<Value> {
    if proposal["reviewer"] != principal || !proposal["change"].is_object() {
        return None;
    }
    match proposal["outcome"].as_str()? {
        "stale" | "ineligible" => Some(proposal),
        "approved" => {
            let revisions = proposal["resulting_revisions"].as_array()?;
            if proposal["change"]["kind"] == "ticket_edit" {
                let ticket = ticket?;
                if revisions.as_slice() != [json!({"id": ticket.id, "version": ticket.base + 1})] {
                    return None;
                }
            } else if revisions.is_empty() {
                return None;
            }
            Some(proposal)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
