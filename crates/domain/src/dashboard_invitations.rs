use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Db, Failure, Operation};
use crate::authority::{Grant, GrantRequest, READ, is_nostr_principal};

const INVITE_SECONDS: i64 = 600;
const DEFAULT_GRANT_SECONDS: i64 = 86_400;
const MAX_GRANT_SECONDS: i64 = 604_800;

pub fn is_dashboard_invitation_target(path: &str) -> bool {
    path.strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, route)| route.starts_with("dashboard/invitations/"))
}

pub fn is_dashboard_web_target(path: &str) -> bool {
    path.strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, route)| route.starts_with("dashboard/"))
}

pub fn next_dashboard_invitation_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    Ok(db
        .query(
            "SELECT retire_at FROM dashboard_invitations ORDER BY retire_at, id LIMIT 1",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .pop()
        .and_then(|row| row["retire_at"].as_i64()))
}

pub fn reap_dashboard_invitations(db: &dyn Db, now: i64) -> Result<(), Failure> {
    db.query(
        "DELETE FROM dashboard_invitations WHERE id IN (
            SELECT id FROM dashboard_invitations
            WHERE retire_at <= ?1 ORDER BY retire_at, id LIMIT 64
         )",
        &[json!(now)],
    )
    .map_err(|_| Failure::internal())?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    scope: String,
    grant_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    invitation_id: String,
    secret: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    invitation_id: String,
    browser_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    invitation_id: String,
}

#[derive(Deserialize)]
struct Invitation {
    id: String,
    issuer: String,
    parent_id: String,
    scope: String,
    expires_at: i64,
    grant_seconds: i64,
    browser_key: Option<String>,
    retire_at: i64,
    grant_id: Option<String>,
    cancelled_at: Option<i64>,
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn random_hex<const N: usize>() -> Result<String, Failure> {
    use std::fmt::Write as _;
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Failure::internal())?;
    let mut hex = String::with_capacity(N * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").map_err(|_| Failure::internal())?;
    }
    Ok(hex)
}

fn digest(id: &str, secret: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"tixology/dashboard-invitation/v1\0");
    hash.update(id);
    hash.update(secret);
    format!("{:x}", hash.finalize())
}

impl Operation<'_> {
    fn parse_invitation<T: DeserializeOwned>(&self) -> Result<T, Failure> {
        serde_json::from_slice(&self.req.body)
            .map_err(|_| Failure::bad_request("invalid invitation request"))
    }

    fn invitation(&self, id: &str) -> Result<Invitation, Failure> {
        if !lower_hex(id, 32) {
            return Err(Failure::forbidden());
        }
        let row = self
            .query(
                "SELECT id, issuer, parent_id, scope, expires_at, grant_seconds, browser_key,
                        retire_at, grant_id, cancelled_at
                 FROM dashboard_invitations WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    fn invitation_parent(&self, invite: &Invitation) -> Result<Grant, Failure> {
        let parent = self
            .live_grant(&invite.parent_id)?
            .ok_or_else(Failure::forbidden)?;
        if parent.recipient != invite.issuer
            || !parent.can_delegate()
            || parent.actions & READ == 0
            || parent.tree != crate::forest::tree(&invite.scope)
            || !invite.scope.starts_with(&parent.branch)
        {
            return Err(Failure::forbidden());
        }
        Ok(parent)
    }

    fn invitation_browser(&self) -> Result<(), Failure> {
        if self.mechanism != Some("nostr") || !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn dashboard_invitation_issue(&self) -> Result<Value, Failure> {
        let input: Issue = self.parse_invitation()?;
        let grant_seconds = input.grant_seconds.unwrap_or(DEFAULT_GRANT_SECONDS);
        if tixology::validate_path(&input.scope).is_err()
            || !matches!(crate::forest::tree(&input.scope), "task" | "spec")
            || matches!(input.scope.as_str(), "/task/" | "/spec/")
            || !(1..=MAX_GRANT_SECONDS).contains(&grant_seconds)
        {
            return Err(Failure::bad_request("invalid invitation scope or duration"));
        }
        let parent = self
            .delegable_parent(&input.scope, READ)?
            .ok_or_else(Failure::forbidden)?;
        if self
            .query("SELECT 1 FROM nodes WHERE path = ?1", &[json!(input.scope)])?
            .is_empty()
        {
            return Err(Failure::forbidden());
        }
        let id = random_hex::<16>()?;
        let secret = random_hex::<32>()?;
        let expires_at = self.req.now + INVITE_SECONDS;
        self.query(
            "INSERT INTO dashboard_invitations
                (id, secret_digest, issuer, parent_id, scope, issued_at, expires_at, grant_seconds)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                json!(id),
                json!(digest(&id, &secret)),
                json!(self.req.principal),
                json!(parent),
                json!(input.scope),
                json!(self.req.now),
                json!(expires_at),
                json!(grant_seconds),
            ],
        )?;
        self.audit_pool("dashboard-invitation-issued", &id, Some(&parent), None)?;
        Ok(json!({
            "version":1, "invitation_id":id, "secret":secret, "expires_at":expires_at,
            "scope":input.scope, "grant_seconds":grant_seconds
        }))
    }

    pub(super) fn dashboard_invitation_preview(&self) -> Result<Value, Failure> {
        self.invitation_browser()?;
        let input: Pair = self.parse_invitation()?;
        if !lower_hex(&input.secret, 64) {
            return Err(Failure::forbidden());
        }
        let invite = self.invitation(&input.invitation_id)?;
        self.invitation_parent(&invite)?;
        if self
            .query(
                "SELECT 1 AS valid FROM dashboard_invitations
             WHERE id = ?1 AND ?2 >= issued_at AND ?2 < expires_at AND secret_digest = ?3
               AND grant_id IS NULL AND cancelled_at IS NULL
               AND (browser_key IS NULL OR browser_key = ?4)",
                &[
                    json!(invite.id),
                    json!(self.req.now),
                    json!(digest(&invite.id, &input.secret)),
                    json!(self.req.principal),
                ],
            )?
            .is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(
            json!({"version":1,"project":self.project,"scope":invite.scope,
                  "invitation_id":invite.id,"browser_key":self.req.principal,
                  "valid_for":invite.expires_at - self.req.now}),
        )
    }

    pub(super) fn dashboard_invitation_pair(&self) -> Result<Value, Failure> {
        self.invitation_browser()?;
        let input: Pair = self.parse_invitation()?;
        if !lower_hex(&input.secret, 64) {
            return Err(Failure::forbidden());
        }
        let invite = self.invitation(&input.invitation_id)?;
        self.invitation_parent(&invite)?;
        let paired = self.query(
            "UPDATE dashboard_invitations
             SET browser_key = ?2, paired_at = COALESCE(paired_at, ?3)
             WHERE id = ?1 AND ?3 >= issued_at AND ?3 < expires_at AND secret_digest = ?4
               AND (browser_key IS NULL OR browser_key = ?2)
             RETURNING id",
            &[
                json!(invite.id),
                json!(self.req.principal),
                json!(self.req.now),
                json!(digest(&invite.id, &input.secret)),
            ],
        )?;
        if paired.is_empty() {
            return Err(Failure::forbidden());
        }
        if invite.browser_key.is_none() {
            self.audit_pool(
                "dashboard-invitation-paired",
                &invite.id,
                Some(&invite.parent_id),
                None,
            )?;
        }
        Ok(json!({
            "version":1, "invitation_id":invite.id,
            "browser_key":self.req.principal,"expires_at":invite.expires_at
        }))
    }

    pub(super) fn dashboard_invitation_approve(&self) -> Result<Value, Failure> {
        let input: Approve = self.parse_invitation()?;
        let invite = self.invitation(&input.invitation_id)?;
        if invite.issuer != self.req.principal
            || invite.browser_key.as_deref() != Some(&input.browser_key)
        {
            return Err(Failure::forbidden());
        }
        let parent = self.invitation_parent(&invite)?;
        if invite.grant_id.is_some() {
            return self.invitation_receipt(&invite);
        }
        if invite.cancelled_at.is_some() || self.req.now >= invite.expires_at {
            return Err(Failure::forbidden());
        }
        let expires_at = self.req.now + invite.grant_seconds;
        let expires_at = parent
            .expires_at
            .map_or(expires_at, |cap| expires_at.min(cap));
        let grant_id = format!("dashboard-{}", invite.id);
        self.delegate_grant(
            GrantRequest {
                id: grant_id.clone(),
                parent_id: invite.parent_id,
                branch: invite.scope,
                actions: vec!["read".into()],
                tree: None,
                expires_at: Some(expires_at),
                delegable: Some(false),
            },
            &input.browser_key,
        )?;
        let consumed = self.query(
            "UPDATE dashboard_invitations
             SET approved_at = ?2, grant_id = ?3, secret_digest = NULL
             WHERE id = ?1 AND ?2 >= paired_at AND ?2 < expires_at
               AND grant_id IS NULL AND cancelled_at IS NULL
             RETURNING id",
            &[json!(invite.id), json!(self.req.now), json!(grant_id)],
        )?;
        if consumed.is_empty() {
            return Err(Failure::forbidden());
        }
        self.audit_pool(
            "dashboard-invitation-approved",
            &invite.id,
            Some(&grant_id),
            None,
        )?;
        Ok(approval(
            &invite.id,
            &input.browser_key,
            &grant_id,
            expires_at,
        ))
    }

    pub(super) fn dashboard_invitation_cancel(&self) -> Result<Value, Failure> {
        let input: Lookup = self.parse_invitation()?;
        let invite = self.invitation(&input.invitation_id)?;
        if invite.issuer != self.req.principal
            || self.req.now >= invite.expires_at
            || invite.grant_id.is_some()
        {
            return Err(Failure::forbidden());
        }
        if invite.cancelled_at.is_none() {
            let cancelled = self.query(
                "UPDATE dashboard_invitations
                 SET cancelled_at = ?2, secret_digest = NULL, browser_key = NULL, paired_at = NULL
                 WHERE id = ?1 AND ?2 >= issued_at AND ?2 < expires_at
                   AND grant_id IS NULL AND cancelled_at IS NULL
                 RETURNING id",
                &[json!(invite.id), json!(self.req.now)],
            )?;
            if cancelled.is_empty() {
                return Err(Failure::forbidden());
            }
            self.audit_pool(
                "dashboard-invitation-cancelled",
                &invite.id,
                Some(&invite.parent_id),
                None,
            )?;
        }
        Ok(json!({"version":1, "invitation_id":input.invitation_id, "cancelled":true}))
    }

    pub(super) fn dashboard_invitation_receipt(&self) -> Result<Value, Failure> {
        self.invitation_browser()?;
        let input: Lookup = self.parse_invitation()?;
        let invite = self.invitation(&input.invitation_id)?;
        if invite.browser_key.as_deref() != Some(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        self.invitation_receipt(&invite)
    }

    fn invitation_receipt(&self, invite: &Invitation) -> Result<Value, Failure> {
        let Some(grant_id) = &invite.grant_id else {
            return Err(Failure::forbidden());
        };
        if self.req.now >= invite.retire_at {
            return Err(Failure::forbidden());
        }
        let grant = self.live_grant(grant_id)?.ok_or_else(Failure::forbidden)?;
        let expires_at = grant.expires_at.ok_or_else(Failure::internal)?;
        Ok(approval(&invite.id, &grant.recipient, grant_id, expires_at))
    }
}

fn approval(id: &str, browser_key: &str, grant: &str, expires_at: i64) -> Value {
    json!({
        "version":1, "invitation_id":id, "browser_key":browser_key,
        "grant_id":grant, "expires_at":expires_at
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MIGRATIONS, Reply, Request, authority::rdf_validation_tests::Sqlite};
    use rusqlite::Connection;

    #[test]
    fn exclusive_deadline_and_parent_expiry() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        let browser = "f".repeat(64);
        db.0.execute_batch(
            "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, expires_at, delegable, depth)
             VALUES ('root', 'owner', 'owner', 'task', '/task/', 1, 1601, 1, 1);
             INSERT INTO nodes(id, path, title) VALUES ('x', '/task/x/', 'X');",
        ).unwrap();
        let mut event = 0;
        let mut post =
            |action: &str, actor: &str, now: i64, body: Value| -> Result<Reply, Failure> {
                event += 1;
                crate::dispatch_authenticated_project(
                    &db,
                    &Request {
                        method: "POST".into(),
                        route: format!("/dashboard/invitations/{action}"),
                        body: serde_json::to_vec(&body).unwrap(),
                        principal: actor.into(),
                        event_id: format!("event-{event}"),
                        valid_until: now + 60,
                        now,
                        operator: "owner".into(),
                    },
                    "test",
                    now * 1_000_000,
                    None,
                    None,
                    "nostr",
                    None,
                )
            };

        let issue = json!({"scope":"/task/x/"});
        let valid = post("issue", "owner", 1000, issue.clone()).unwrap().body;
        let late = post("issue", "owner", 1000, issue.clone()).unwrap().body;
        let expired = post("issue", "owner", 1000, issue).unwrap().body;
        let pairing = |invite: &Value| json!({"invitation_id":invite["invitation_id"],"secret":invite["secret"]});
        let approval =
            |invite: &Value| json!({"invitation_id":invite["invitation_id"],"browser_key":browser});
        assert_eq!(valid["expires_at"], 1600);
        assert_eq!(
            post("pair", &browser, 1599, pairing(&valid))
                .unwrap()
                .status,
            200
        );
        assert_eq!(
            post("pair", &browser, 1599, pairing(&late)).unwrap().status,
            200
        );
        let approved = post("approve", "owner", 1599, approval(&valid))
            .unwrap()
            .body;
        assert_eq!(approved["expires_at"], 1601);
        assert_eq!(
            post("pair", &browser, 1600, pairing(&expired))
                .err()
                .unwrap()
                .status,
            403
        );
        assert_eq!(
            post("approve", "owner", 1600, approval(&late))
                .err()
                .unwrap()
                .status,
            403
        );
        let lookup = json!({"invitation_id":valid["invitation_id"]});
        assert_eq!(
            post("receipt", &browser, 1600, lookup.clone())
                .unwrap()
                .body,
            approved
        );
        assert_eq!(
            post("receipt", &browser, 1601, lookup)
                .err()
                .unwrap()
                .status,
            403
        );
        let grants: i64 =
            db.0.query_row(
                "SELECT count(*) FROM grants WHERE parent_id='root'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(grants, 1);
    }
}
