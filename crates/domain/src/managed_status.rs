//! Bounded, task-scoped host status and fresh reader refresh requests.

mod model;

use std::collections::{BTreeMap, btree_map::Entry};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation, Reply, authority::is_nostr_principal, forest::not_found,
    managed_commands::PendingCommands,
};

use model::{Grant, Host, Refresh, Snapshot, identifier, nonce};

pub(super) const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_HOSTS: i64 = 64;
const MAX_AGENTS: usize = 32;
const MAX_NONCES: usize = 8;
const MAX_NONCE_FENCES: i64 = 65_536;
const TTL_MS: i64 = 15_000;
const HOST_FIELDS: &str = "host,reporter,reader,expires_at,observed_at,received_at";

fn reply(status: u16, body: Value) -> Reply {
    Reply { status, body }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

#[derive(Deserialize)]
struct Answer {
    received_at: i64,
    snapshot: String,
}

fn projection(
    host: Host,
    answer: Option<Answer>,
    pending: i64,
    now: i64,
) -> Result<Value, Failure> {
    let (status, time, raw) = match answer {
        Some(answer) => ("current", Some(answer.received_at), Some(answer.snapshot)),
        None => {
            let status = match host.received_at {
                None => "unknown",
                Some(received) if received.saturating_add(TTL_MS) > now => "cached",
                Some(_) => "disconnected",
            };
            (status, host.received_at, host.snapshot)
        }
    };
    let snapshot = raw
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
        .map_err(|_| Failure::internal())?;
    Ok(
        json!({"host":host.host,"reporter":host.reporter,"reader":host.reader,
        "status":status,"received_at":time,"snapshot":snapshot,"pending_commands":pending}),
    )
}

impl Operation<'_> {
    pub(super) fn managed_status(&self, task: &str, route: &[&str]) -> Result<Reply, Failure> {
        if self.req.valid_until < self.req.now {
            return Err(Failure::new(401, "authentication event expired"));
        }
        if !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        if let ("POST", ["grants", host, "revoke"]) = (self.req.method.as_str(), route) {
            return self.revoke_status_grant(task, host);
        }
        let path = self.command_task_path(task)?;
        match (self.req.method.as_str(), route) {
            ("POST", ["grants"]) => self.create_status_grant(task, &path),
            ("GET", []) => self.list_status(task, &path),
            ("GET", [host]) => self.read_status(task, &path, host, None),
            ("GET", [host, "follow", nonce]) => self.read_status(task, &path, host, Some(nonce)),
            ("POST", [host, "refresh"]) => self.request_status(task, &path, host),
            ("GET", [host, "requests"]) => self.status_requests(task, &path, host),
            ("POST", [host, "snapshot"]) => self.publish_status(task, &path, host),
            _ => Err(not_found()),
        }
    }

    fn status_now(&self) -> i64 {
        self.now_micros / 1000
    }

    fn status_operator(&self) -> Result<(), Failure> {
        if self.req.principal == self.req.operator {
            return Ok(());
        }
        Err(Failure::forbidden())
    }

    fn status_host(
        &self,
        task: &str,
        path: &str,
        id: &str,
        reporting: bool,
    ) -> Result<Host, Failure> {
        if !identifier(id) {
            return Err(Failure::bad_request("invalid managed status host ID"));
        }
        let row = self
            .query(
                &format!(
                    "SELECT {HOST_FIELDS},CASE WHEN ?4 THEN NULL ELSE snapshot END AS snapshot
                      FROM managed_status_hosts
                      WHERE host=?1 AND task_id=?2 AND expires_at>?3 AND revoked_at IS NULL"
                ),
                &[
                    json!(id),
                    json!(task),
                    json!(self.status_now()),
                    json!(i64::from(reporting)),
                ],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let host: Host = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        let actor = if reporting {
            &host.reporter
        } else {
            &host.reader
        };
        if self.req.principal != *actor
            || !self.command_readable(&host.reader, path)?
            || !self.command_readable(&host.reporter, path)?
        {
            return Err(not_found());
        }
        Ok(host)
    }

    fn status_number(&self, sql: &str, params: &[Value]) -> Result<i64, Failure> {
        self.query(sql, params)?
            .pop()
            .and_then(|row| row["size"].as_i64())
            .ok_or_else(Failure::internal)
    }

    fn create_status_grant(&self, task: &str, path: &str) -> Result<Reply, Failure> {
        self.status_operator()?;
        let grant: Grant = self.parse()?;
        grant.validate()?;
        if !self.command_readable(&grant.reader, path)?
            || !self.command_readable(&grant.reporter, path)?
        {
            return Err(not_found());
        }
        if grant.expires_at <= self.status_now() {
            return Err(conflict("managed status grant must have a fresh expiry"));
        }
        if !self
            .query(
                "SELECT 1 FROM managed_status_hosts WHERE host=?1",
                &[json!(grant.host)],
            )?
            .is_empty()
        {
            return Err(conflict("managed status host ID already used"));
        }
        if self.status_number("SELECT count(*) AS size FROM managed_status_hosts", &[])?
            >= MAX_HOSTS
        {
            return Err(Failure::new(429, "managed status host capacity reached"));
        }
        self.consume_event()?;
        self.query(
            "INSERT INTO managed_status_hosts(host,task_id,reporter,reader,expires_at)
             VALUES(?1,?2,?3,?4,?5)",
            &[
                json!(grant.host),
                json!(task),
                json!(grant.reporter),
                json!(grant.reader),
                json!(grant.expires_at),
            ],
        )?;
        Ok(reply(201, json!(grant)))
    }

    fn revoke_status_grant(&self, task: &str, id: &str) -> Result<Reply, Failure> {
        self.status_operator()?;
        if !identifier(id) {
            return Err(Failure::bad_request("invalid managed status host ID"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Empty {}
        self.parse::<Empty>()?;
        if self.query(
            "SELECT 1 FROM managed_status_hosts WHERE host=?1 AND task_id=?2 AND revoked_at IS NULL",
            &[json!(id), json!(task)],
        )?.is_empty() {
            return Err(not_found());
        }
        self.consume_event()?;
        self.query(
            "UPDATE managed_status_hosts SET revoked_at=?2,snapshot=NULL,received_at=NULL,observed_at=NULL
             WHERE host=?1",
            &[json!(id),json!(self.status_now())],
        )?;
        self.query(
            "UPDATE managed_status_refreshes SET snapshot=NULL WHERE host=?1 AND snapshot IS NOT NULL",
            &[json!(id)],
        )?;
        Ok(reply(200, json!({"host":id,"revoked":true})))
    }

    fn read_status(
        &self,
        task: &str,
        path: &str,
        id: &str,
        follow: Option<&str>,
    ) -> Result<Reply, Failure> {
        let host = self.status_host(task, path, id, false)?;
        let now = self.status_now();
        let answer = if let Some(value) = follow {
            if !nonce(value) {
                return Err(Failure::bad_request("invalid managed status nonce"));
            }
            self.query(
                "SELECT answered_at AS received_at,snapshot FROM managed_status_refreshes
                 WHERE host=?1 AND nonce=?2 AND expires_at>?3 AND snapshot IS NOT NULL",
                &[json!(id), json!(value), json!(now)],
            )?
            .pop()
            .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
            .transpose()?
        } else {
            None
        };
        let pending = pending_for(
            &host,
            self.pending_commands_by_audience(task, path)?.as_ref(),
        );
        Ok(reply(200, projection(host, answer, pending, now)?))
    }

    fn list_status(&self, task: &str, path: &str) -> Result<Reply, Failure> {
        let reader = &self.req.principal;
        let now = self.status_now();
        if !self.command_readable(reader, path)? {
            return Err(not_found());
        }
        let rows = self.query(
            &format!("SELECT {HOST_FIELDS},snapshot FROM managed_status_hosts
                      WHERE task_id=?1 AND reader=?2 AND revoked_at IS NULL AND expires_at>?3 ORDER BY host"),
            &[json!(task),json!(reader),json!(now)],
        )?;
        if rows.is_empty() {
            return Ok(reply(200, json!({"items":[]})));
        }
        let pending = self.pending_commands_by_audience(task, path)?;
        let mut allowed = BTreeMap::new();
        let mut items = Vec::new();
        for row in rows {
            let host: Host = serde_json::from_value(row).map_err(|_| Failure::internal())?;
            let reporter_live = match allowed.entry(host.reporter.clone()) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => *entry.insert(self.command_readable(&host.reporter, path)?),
            };
            if reporter_live {
                let count = pending_for(&host, pending.as_ref());
                items.push(projection(host, None, count, now)?);
            }
        }
        Ok(reply(200, json!({"items":items})))
    }

    fn clear_stale_status_answers(&self, id: &str, now: i64) -> Result<(), Failure> {
        self.query(
            "UPDATE managed_status_refreshes SET snapshot=NULL
             WHERE host=?1 AND snapshot IS NOT NULL AND expires_at<=?2",
            &[json!(id), json!(now)],
        )?;
        Ok(())
    }

    fn request_status(&self, task: &str, path: &str, id: &str) -> Result<Reply, Failure> {
        let host = self.status_host(task, path, id, false)?;
        let refresh: Refresh = self.parse()?;
        if !nonce(&refresh.nonce) {
            return Err(Failure::bad_request("invalid managed status nonce"));
        }
        if !self
            .query(
                "SELECT 1 FROM managed_status_refreshes WHERE host=?1 AND nonce=?2",
                &[json!(id), json!(refresh.nonce)],
            )?
            .is_empty()
        {
            return Err(conflict("managed status nonce already used"));
        }
        let now = self.status_now();
        // Rows are never removed, so the indexed maximum is this host's
        // permanent fence count without scanning its expired requests.
        let serial = self.status_number(
            "SELECT coalesce(max(serial),0) AS size FROM managed_status_refreshes WHERE host=?1",
            &[json!(id)],
        )?;
        if serial >= MAX_NONCE_FENCES
            || self.status_number(
                "SELECT count(*) AS size FROM managed_status_refreshes WHERE host=?1 AND expires_at>?2",
                &[json!(id), json!(now)],
            )? >= MAX_NONCES as i64
        {
            return Err(Failure::new(429, "managed status refresh capacity reached"));
        }
        self.consume_event()?;
        self.clear_stale_status_answers(id, now)?;
        self.query(
            "INSERT INTO managed_status_refreshes(serial,nonce,host,requested_at,expires_at) VALUES(?1,?2,?3,?4,?5)",
            &[
                json!(serial + 1), json!(refresh.nonce), json!(id), json!(now),
                json!(host.expires_at.min(now.saturating_add(TTL_MS))),
            ],
        )?;
        Ok(reply(200, json!({"nonce":refresh.nonce})))
    }

    fn status_requests(&self, task: &str, path: &str, id: &str) -> Result<Reply, Failure> {
        self.status_host(task, path, id, true)?;
        let rows = self.query(
            "SELECT nonce FROM managed_status_refreshes WHERE host=?1 AND expires_at>?2 AND answered_at IS NULL
             ORDER BY requested_at,nonce",
            &[json!(id),json!(self.status_now())],
        )?;
        let nonces: Vec<_> = rows.iter().map(|row| row["nonce"].clone()).collect();
        Ok(reply(200, json!({"nonces":nonces})))
    }

    fn publish_status(&self, task: &str, path: &str, id: &str) -> Result<Reply, Failure> {
        let host = self.status_host(task, path, id, true)?;
        let snapshot: Snapshot = self.parse()?;
        let now = self.status_now();
        snapshot.validate(id, now)?;
        if host
            .observed_at
            .is_some_and(|previous| snapshot.observed_at <= previous)
        {
            return Err(conflict("managed status snapshot is out of order"));
        }
        let body = serde_json::to_string(&snapshot).map_err(|_| Failure::internal())?;
        let nonces = serde_json::to_string(&snapshot.nonces).map_err(|_| Failure::internal())?;
        if !snapshot.nonces.is_empty()
            && self.status_number(
                "SELECT count(*) AS size FROM managed_status_refreshes
             WHERE host=?1 AND expires_at>?2 AND requested_at<=?3 AND answered_at IS NULL
               AND nonce IN (SELECT value FROM json_each(?4))",
                &[
                    json!(id),
                    json!(now),
                    json!(snapshot.observed_at),
                    json!(nonces),
                ],
            )? != snapshot.nonces.len() as i64
        {
            return Err(conflict(
                "managed status snapshot includes a stale or unknown refresh",
            ));
        }
        self.consume_event()?;
        self.clear_stale_status_answers(id, now)?;
        self.query(
            "UPDATE managed_status_hosts SET observed_at=?2,received_at=?3,snapshot=?4 WHERE host=?1",
            &[json!(id),json!(snapshot.observed_at),json!(now),json!(body)],
        )?;
        if !snapshot.nonces.is_empty() {
            self.query(
                "UPDATE managed_status_refreshes SET answered_at=?2,snapshot=?3
                 WHERE host=?1 AND nonce IN (SELECT value FROM json_each(?4))",
                &[json!(id), json!(now), json!(body), json!(nonces)],
            )?;
        }
        Ok(reply(200, json!({"host":id,"received_at":now})))
    }
}

fn pending_for(host: &Host, pending: Option<&PendingCommands>) -> i64 {
    pending.map_or(0, |pending| pending.for_target(&host.reporter, &host.host))
}
