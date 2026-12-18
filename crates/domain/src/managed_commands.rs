//! Task-scoped commands carried by authenticated Tix requests. The server
//! records authorization and outcomes; the target implements command handling.

mod model;

use std::collections::{BTreeMap, btree_map::Entry};

use serde_json::{Value, json};

use crate::{
    Failure, Operation, Reply,
    authority::{CLAIM, READ, is_nostr_principal},
    forest::not_found,
};

use model::{Action, Grant, Proof, Record, Submission, identifier};

const MAX_GRANTS: i64 = 1024;
const MAX_OPERATIONS: i64 = 4096;
const MAX_ACTIVE: i64 = 32;
const MAX_TEXT_BYTES: usize = 2048;
// UTF-8 payload strings can expand sixfold as JSON escape sequences.
pub(super) const MAX_BODY_BYTES: usize = 16 * 1024;

const RECORD_FIELDS: &str = "c.operation,c.grant,g.issuer,g.target,g.audience,g.command,
    g.generation,c.expires_at,c.payload,c.digest,c.version,c.state,c.result,c.updated_at";
const ACTIVE_STATES: &str = "c.state IN ('submitted','accepted','running','cancel_requested')";

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn reply(status: u16, body: Value) -> Reply {
    Reply { status, body }
}

pub(super) struct PendingCommands {
    target: String,
    by_audience: BTreeMap<String, i64>,
}

impl PendingCommands {
    pub(super) fn for_target(&self, target: &str, audience: &str) -> i64 {
        if self.target == target {
            return self.by_audience.get(audience).copied().unwrap_or(0);
        }
        0
    }
}

impl Operation<'_> {
    pub(super) fn managed_commands(&self, task: &str, route: &[&str]) -> Result<Reply, Failure> {
        if self.req.valid_until < self.req.now {
            return Err(Failure::new(401, "authentication event expired"));
        }
        if !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        if let ("POST", ["grants", grant, "revoke"]) = (self.req.method.as_str(), route) {
            return self.revoke_command_grant(task, grant);
        }
        let path = self.command_task_path(task)?;
        match (self.req.method.as_str(), route) {
            ("POST", ["grants"]) => self.create_command_grant(task, &path),
            ("POST", []) => self.submit_command(task, &path),
            ("GET", []) => self.deliver_commands(task, &path),
            ("GET", [operation]) => self.get_command(task, &path, operation),
            ("POST", [operation, action]) => {
                let action = Action::parse(action).ok_or_else(not_found)?;
                self.transition_command(task, &path, operation, action)
            }
            _ => Err(not_found()),
        }
    }

    fn command_now(&self) -> i64 {
        self.now_micros / 1000
    }

    pub(super) fn command_task_path(&self, task: &str) -> Result<String, Failure> {
        tixology::validate_id(task).map_err(|_| not_found())?;
        self.query(
            "SELECT path FROM nodes WHERE id=?1 AND substr(path,1,6)='/task/'",
            &[json!(task)],
        )?
        .pop()
        .and_then(|row| row["path"].as_str().map(str::to_owned))
        .ok_or_else(not_found)
    }

    pub(super) fn command_readable(&self, principal: &str, path: &str) -> Result<bool, Failure> {
        Ok(!self.key_revoked(principal)? && self.permitted_for(principal, "task", path, READ)?)
    }

    fn command_participants(&self, issuer: &str, target: &str, path: &str) -> Result<(), Failure> {
        if self.command_readable(issuer, path)? && self.command_readable(target, path)? {
            return Ok(());
        }
        Err(not_found())
    }

    fn command_lease(&self, task: &str, path: &str) -> Result<Option<Value>, Failure> {
        let Some(lease) = self.active_work_lease(task)? else {
            return Ok(None);
        };
        let owner = lease["owner"].as_str().ok_or_else(Failure::internal)?;
        if !self.permitted_for(owner, "task", path, CLAIM)? {
            return Ok(None);
        }
        let Some(grant) = lease["claim_grant_id"].as_str() else {
            return Ok(None);
        };
        if self.live_grant(grant)?.is_none() {
            return Ok(None);
        }
        let Some(lineage) = lease["claim_lineage"].as_str() else {
            return Ok(None);
        };
        let stored_lineage: Value =
            serde_json::from_str(lineage).map_err(|_| Failure::internal())?;
        if stored_lineage != self.claim_lineage(grant)? {
            return Ok(None);
        }
        Ok(Some(lease))
    }

    fn command_lease_matches(
        &self,
        task: &str,
        path: &str,
        target: &str,
        generation: &str,
    ) -> Result<bool, Failure> {
        Ok(self
            .command_lease(task, path)?
            .is_some_and(|lease| lease["owner"] == target && lease["generation"] == generation))
    }

    fn active_command_grant(&self, task: &str, id: &str) -> Result<Grant, Failure> {
        if !identifier(id) {
            return Err(Failure::bad_request("invalid managed command grant ID"));
        }
        let row = self
            .query(
                "SELECT grant,issuer,target,audience,command,generation,expires_at
             FROM managed_command_grants WHERE grant=?1 AND task_id=?2 AND revoked_at IS NULL",
                &[json!(id), json!(task)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    fn command_record(&self, task: &str, operation: &str) -> Result<Record, Failure> {
        if !identifier(operation) {
            return Err(Failure::bad_request("invalid managed operation ID"));
        }
        let row = self
            .query(
                &format!(
                    "SELECT {RECORD_FIELDS} FROM managed_task_commands c
                 JOIN managed_command_grants g USING(grant)
                 WHERE c.operation=?1 AND g.task_id=?2 AND g.revoked_at IS NULL"
                ),
                &[json!(operation), json!(task)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let record: Record = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if self.req.principal != record.issuer && self.req.principal != record.target {
            return Err(not_found());
        }
        Ok(record)
    }

    fn require_command_operator(&self) -> Result<(), Failure> {
        if self.req.principal == self.req.operator {
            return Ok(());
        }
        Err(Failure::forbidden())
    }

    fn command_count(&self, query: &str, args: &[Value]) -> Result<i64, Failure> {
        self.query(query, args)?
            .pop()
            .and_then(|row| row["size"].as_i64())
            .ok_or_else(Failure::internal)
    }

    fn create_command_grant(&self, task: &str, path: &str) -> Result<Reply, Failure> {
        self.require_command_operator()?;
        let grant: Grant = self.parse()?;
        grant.validate()?;
        self.command_participants(&grant.issuer, &grant.target, path)?;
        if grant.expires_at <= self.command_now()
            || !self.command_lease_matches(task, path, &grant.target, &grant.generation)?
        {
            return Err(conflict(
                "managed command grant requires a current target lease and fresh expiry",
            ));
        }
        if !self
            .query(
                "SELECT 1 FROM managed_command_grants WHERE grant=?1",
                &[json!(grant.grant)],
            )?
            .is_empty()
        {
            return Err(conflict("managed command grant ID already used"));
        }
        if self.command_count("SELECT count(*) AS size FROM managed_command_grants", &[])?
            >= MAX_GRANTS
        {
            return Err(Failure::new(429, "managed command grant capacity reached"));
        }
        self.consume_event()?;
        self.query(
            "INSERT INTO managed_command_grants(grant,task_id,issuer,target,audience,command,generation,expires_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            &[json!(grant.grant), json!(task), json!(grant.issuer), json!(grant.target),
              json!(grant.audience), json!(grant.command), json!(grant.generation), json!(grant.expires_at)],
        )?;
        Ok(reply(201, json!(grant)))
    }

    fn revoke_command_grant(&self, task: &str, id: &str) -> Result<Reply, Failure> {
        self.require_command_operator()?;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Empty {}
        self.parse::<Empty>()?;
        self.active_command_grant(task, id)?;
        self.consume_event()?;
        self.query(
            "UPDATE managed_command_grants SET revoked_at=?2 WHERE grant=?1",
            &[json!(id), json!(self.command_now())],
        )?;
        Ok(reply(200, json!({"grant":id,"revoked":true})))
    }

    fn submit_command(&self, task: &str, path: &str) -> Result<Reply, Failure> {
        let input: Submission = self.parse()?;
        input.validate()?;
        let grant = self.active_command_grant(task, &input.grant)?;
        if self.req.principal != grant.issuer {
            return Err(Failure::forbidden());
        }
        self.command_participants(&grant.issuer, &grant.target, path)?;
        let now = self.command_now();
        if !input.matches_grant(&grant)
            || input.expires_at <= now
            || !self.command_lease_matches(task, path, &grant.target, &grant.generation)?
        {
            return Err(conflict(
                "managed command grant, lease or expiry does not match",
            ));
        }
        if !self
            .query(
                "SELECT 1 FROM managed_task_commands WHERE operation=?1",
                &[json!(input.operation)],
            )?
            .is_empty()
        {
            return Err(conflict("managed operation ID already used"));
        }
        if self.command_count("SELECT count(*) AS size FROM managed_task_commands", &[])? >= MAX_OPERATIONS
            || self.command_count(
                &format!("SELECT count(*) AS size FROM managed_task_commands c JOIN managed_command_grants g USING(grant)
                          WHERE g.task_id=?1 AND g.target=?2 AND g.generation=?3 AND g.revoked_at IS NULL
                            AND c.expires_at>?4 AND {ACTIVE_STATES}"),
                &[json!(task), json!(grant.target), json!(grant.generation), json!(now)],
            )? >= MAX_ACTIVE
        {
            return Err(Failure::new(429, "managed command capacity reached"));
        }
        self.consume_event()?;
        self.query(
            "INSERT INTO managed_task_commands(operation,grant,expires_at,payload,digest,version,state,updated_at)
             VALUES(?1,?2,?3,?4,?5,1,'submitted',?6)",
            &[json!(input.operation),json!(input.grant),json!(input.expires_at),
              json!(input.payload),json!(input.digest),json!(now)],
        )?;
        Ok(reply(
            201,
            json!(self.command_record(task, &input.operation)?),
        ))
    }

    fn deliver_commands(&self, task: &str, path: &str) -> Result<Reply, Failure> {
        let actor = &self.req.principal;
        if !self.command_readable(actor, path)? {
            return Err(not_found());
        }
        let Some(lease) = self
            .command_lease(task, path)?
            .filter(|lease| lease["owner"] == *actor)
        else {
            return Ok(reply(200, json!({"items": []})));
        };
        let mut items = Vec::new();
        for row in self.query(
            &format!("SELECT {RECORD_FIELDS} FROM managed_task_commands c JOIN managed_command_grants g USING(grant)
                      WHERE g.task_id=?1 AND g.target=?2 AND g.generation=?3 AND g.revoked_at IS NULL
                        AND c.expires_at>?4 AND {ACTIVE_STATES} ORDER BY c.updated_at,c.operation"),
            &[json!(task),json!(actor),lease["generation"].clone(),json!(self.command_now())],
        )? {
            let issuer = row["issuer"].as_str().ok_or_else(Failure::internal)?;
            if self.command_readable(issuer, path)? {
                items.push(row);
            }
        }
        Ok(reply(200, json!({"items":items})))
    }

    // One grouped query, with no command bodies or identifiers in the
    // projection. The live task lease determines the only possible target.
    pub(super) fn pending_commands_by_audience(
        &self,
        task: &str,
        path: &str,
    ) -> Result<Option<PendingCommands>, Failure> {
        let Some(lease) = self.command_lease(task, path)? else {
            return Ok(None);
        };
        let owner = lease["owner"].as_str().ok_or_else(Failure::internal)?;
        if !self.command_readable(owner, path)? {
            return Ok(None);
        }
        let mut counts = BTreeMap::new();
        let mut issuers = BTreeMap::new();
        for row in self.query(
            &format!("SELECT g.audience,g.issuer,count(*) AS size FROM managed_task_commands c
                      JOIN managed_command_grants g USING(grant)
                      WHERE g.task_id=?1 AND g.target=?2 AND g.generation=?3 AND g.revoked_at IS NULL
                        AND c.expires_at>?4 AND {ACTIVE_STATES} GROUP BY g.audience,g.issuer"),
            &[json!(task), json!(owner), lease["generation"].clone(), json!(self.command_now())],
        )? {
            let issuer = row["issuer"].as_str().ok_or_else(Failure::internal)?;
            let readable = match issuers.entry(issuer.to_owned()) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    *entry.insert(self.command_readable(issuer, path)?)
                }
            };
            if readable {
                let audience = row["audience"].as_str().ok_or_else(Failure::internal)?;
                let size = row["size"].as_i64().ok_or_else(Failure::internal)?;
                *counts.entry(audience.to_owned()).or_default() += size;
            }
        }
        Ok(Some(PendingCommands {
            target: owner.to_owned(),
            by_audience: counts,
        }))
    }

    fn command_fence_live(&self, task: &str, path: &str, record: &Record) -> Result<bool, Failure> {
        Ok(record.expires_at > self.command_now()
            && self.command_lease_matches(task, path, &record.target, &record.generation)?)
    }

    fn get_command(&self, task: &str, path: &str, operation: &str) -> Result<Reply, Failure> {
        let mut record = self.command_record(task, operation)?;
        self.command_participants(&record.issuer, &record.target, path)?;
        if record.state.active() && !self.command_fence_live(task, path, &record)? {
            // Read-only projection: version and updated_at describe the last
            // committed decision, which remains the proof for reporting unknown.
            record.state = record.state.with_lost_fence();
        }
        Ok(reply(200, json!(record)))
    }

    fn transition_command(
        &self,
        task: &str,
        path: &str,
        operation: &str,
        action: Action,
    ) -> Result<Reply, Failure> {
        let proof: Proof = self.parse()?;
        proof.validate(action)?;
        let mut record = self.command_record(task, operation)?;
        self.command_participants(&record.issuer, &record.target, path)?;
        let authorized_actor = if action.issuer_only() {
            &record.issuer
        } else {
            &record.target
        };
        if self.req.principal != *authorized_actor {
            return Err(Failure::forbidden());
        }
        if !proof.matches(&record) {
            return Err(conflict(
                "managed command proof does not match current record",
            ));
        }
        let live = self.command_fence_live(task, path, &record)?;
        record.state = record.state.transition(action, live, proof.success)?;
        record.version += 1;
        record.result = proof.result;
        record.updated_at = self.command_now().max(record.updated_at);
        self.consume_event()?;
        self.query(
            "UPDATE managed_task_commands SET version=?2,state=?3,result=?4,updated_at=?5 WHERE operation=?1",
            &[json!(operation),json!(record.version),json!(record.state),json!(record.result),json!(record.updated_at)],
        )?;
        Ok(reply(200, json!(record)))
    }
}
