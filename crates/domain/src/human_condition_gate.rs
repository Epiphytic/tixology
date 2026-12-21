//! Destination-owned, externally satisfied approval gates.
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_identity::human_condition::{Authority, verify_condition};

use crate::{
    Failure, Operation,
    authority::{READ, WRITE, is_nostr_principal},
    forest::{not_found, tree},
    tasks::MAX_SAFE_INTEGER,
    validate_id,
};

const MAX_PROOF_BYTES: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawal {
    revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    operation: String,
    proof: String,
}

fn conflict() -> Failure {
    Failure::new(409, "human condition gate is blocked or has changed")
}

impl Operation<'_> {
    fn condition_access(&self, id: &str, admin: bool) -> Result<(), Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        if admin
            && (self.req.principal != self.req.operator
                || !self.permitted("task", &node.path, WRITE)?)
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn require_human_condition_released(&self, id: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 FROM human_condition_gates WHERE task_id = ?1 AND state <> 'released'",
                &[json!(id)],
            )?
            .is_empty()
        {
            return Err(Failure::new(409, "task awaits an external human condition"));
        }
        Ok(())
    }

    pub(super) fn read_human_condition(&self, id: &str, audit: bool) -> Result<Value, Failure> {
        self.condition_access(id, audit)?;
        if audit {
            return Ok(json!({"events": self.query(
                "SELECT revision, kind, actor, recorded_at, operation
                 FROM human_condition_events WHERE task_id = ?1
                 ORDER BY revision DESC, kind LIMIT 50", &[json!(id)])?}));
        }
        self.query(
            "SELECT revision, state FROM human_condition_gates WHERE task_id = ?1",
            &[json!(id)],
        )?
        .pop()
        .ok_or_else(not_found)
    }

    pub(super) fn change_human_condition(
        &self,
        id: &str,
        withdraw: bool,
    ) -> Result<Value, Failure> {
        self.condition_access(id, true)?;
        let (revision, policy, kind) = if withdraw {
            let input: Withdrawal = self.parse()?;
            (input.revision, Value::Null, "withdrawn")
        } else {
            let input: Authority = self.parse()?;
            if ![
                &input.condition,
                &input.audience,
                &input.challenge,
                &input.issuer,
            ]
            .into_iter()
            .all(|value| is_nostr_principal(value))
                || !(0..input.valid_until).contains(&input.valid_from)
                || input.valid_until <= self.req.now
                || input.valid_until > MAX_SAFE_INTEGER
            {
                return Err(Failure::bad_request("invalid human condition authority"));
            }
            let revision = i64::try_from(input.revision)
                .map_err(|_| Failure::bad_request("invalid human condition revision"))?;
            (
                revision,
                json!(serde_json::to_string(&input).map_err(|_| Failure::internal())?),
                "waiting",
            )
        };
        if !(1..=MAX_SAFE_INTEGER).contains(&revision) {
            return Err(Failure::bad_request("invalid human condition revision"));
        }
        let updated = self.query(
            "INSERT INTO human_condition_gates(task_id, revision, policy, state)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(task_id) DO UPDATE SET revision = excluded.revision,
             policy = excluded.policy, state = excluded.state
             WHERE human_condition_gates.revision < excluded.revision
             RETURNING revision, state",
            &[json!(id), json!(revision), policy.clone(), json!(kind)],
        )?;
        if let Some(row) = updated.into_iter().next() {
            self.query(
                "INSERT INTO human_condition_events(task_id, revision, kind, actor, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    json!(id),
                    json!(revision),
                    json!(kind),
                    json!(self.req.principal),
                    json!(self.req.now),
                ],
            )?;
            return Ok(row);
        }
        self.query(
            "SELECT revision, state FROM human_condition_gates
             WHERE task_id = ?1 AND revision = ?2 AND policy IS ?3",
            &[json!(id), json!(revision), policy],
        )?
        .pop()
        .ok_or_else(conflict)
    }

    pub(super) fn deliver_human_condition(&self, id: &str) -> Result<Value, Failure> {
        self.condition_access(id, false)?;
        let node = self.load_node(id)?;
        if !self.permitted("task", &node.path, WRITE)? {
            return Err(Failure::forbidden());
        }
        let input: Delivery = self.parse()?;
        validate_id(&input.operation)?;
        if input.proof.len() > MAX_PROOF_BYTES {
            return Err(Failure::bad_request("human condition proof is too large"));
        }
        let digest = format!("{:x}", Sha256::digest(input.proof.as_bytes()));
        let mut args = vec![
            json!(id),
            json!(self.req.principal),
            json!(input.operation),
            json!(digest),
        ];
        if let Some(prior) = self
            .query(
                "SELECT revision, kind AS state, recorded_at, proof_digest = ?4 AS same
             FROM human_condition_events WHERE task_id = ?1 AND actor = ?2 AND operation = ?3",
                &args,
            )?
            .pop()
        {
            if prior["same"] != 1 {
                return Err(conflict());
            }
            return Ok(
                json!({"revision":prior["revision"],"state":prior["state"],"recorded_at":prior["recorded_at"]}),
            );
        }
        let current = self
            .query(
                "SELECT policy FROM human_condition_gates WHERE task_id = ?1 AND state = 'waiting'",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(conflict)?;
        let policy = current["policy"].as_str().ok_or_else(Failure::internal)?;
        let authority =
            serde_json::from_str::<Authority>(policy).map_err(|_| Failure::internal())?;
        let verified = verify_condition(input.proof.as_bytes(), &authority, self.req.now)
            .map_err(|_| conflict())?;
        let replay_key =
            verified
                .replay_key()
                .iter()
                .fold(String::with_capacity(64), |mut out, byte| {
                    use std::fmt::Write as _;
                    write!(out, "{byte:02x}").expect("writing a String succeeds");
                    out
                });
        args.extend([
            json!(verified.revision()),
            json!(self.req.now),
            json!(replay_key),
            json!(policy),
        ]);
        // The INSERT and release trigger are one SQL statement. Both the exact
        // current policy and the globally unique, permanent receipt use are fenced.
        self.query(
            "INSERT INTO human_condition_events(task_id, revision, kind, actor, recorded_at, operation,
                                                proof_digest, replay_key)
             SELECT ?1, ?5, 'released', ?2, ?6, ?3, ?4, ?7
             WHERE EXISTS (SELECT 1 FROM human_condition_gates
                           WHERE task_id = ?1 AND revision = ?5 AND state = 'waiting' AND policy = ?8)
             ON CONFLICT DO NOTHING RETURNING revision, kind AS state, recorded_at",
            &args,
        )?.pop().ok_or_else(conflict)
    }
}
