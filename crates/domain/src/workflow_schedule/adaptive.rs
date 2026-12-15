use std::collections::{BTreeMap, btree_map::Entry};

use serde::Deserialize;
use serde_json::{Value, json};

use super::preview::MICROS;
use super::{Failure, Operation, scaling};
use crate::workflow_artifacts::valid_sha256;

const DEFAULT_WINDOW: u64 = 300;
const DEFAULT_TTL: u64 = 300;
const DEFAULT_BUDGET: u64 = 5;
const MAX_EVENTS: usize = 64;
const MAX_OBSERVATIONS: usize = 4096;
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";

pub(super) type ActiveBuilderScopes = BTreeMap<String, Vec<(String, Value)>>;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tick {
    window: Option<u64>,
    ttl: Option<u64>,
    budget: Option<u64>,
    #[serde(default)]
    events: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    id: String,
    kind: String,
    digest: String,
    other: Option<String>,
}

impl Observation {
    fn is_progress(&self) -> bool {
        matches!(self.kind.as_str(), "diff" | "test" | "log" | "resolved")
    }

    fn valid(&self) -> bool {
        valid_sha256(&self.digest)
            && if self.is_progress() {
                self.other.is_none()
            } else {
                matches!(
                    self.kind.as_str(),
                    "overlap" | "invalidated" | "repair" | "review_retry" | "test_retry"
                ) && self.other.as_ref().is_some_and(|other| other != &self.id)
            }
    }
}

pub(super) fn task_scope(document: &Value) -> Result<Value, Failure> {
    let text = document.as_str().ok_or_else(Failure::internal)?;
    let doc: Value = serde_json::from_str(text).map_err(|_| Failure::internal())?;
    Ok(doc.get("scaling_scope").cloned().unwrap_or(Value::Null))
}

fn decode(row: &Value, field: &str) -> Result<Value, Failure> {
    match row[field].as_str() {
        Some(text) => serde_json::from_str(text).map_err(|_| Failure::internal()),
        None => Ok(Value::Null),
    }
}

fn public_decision(result: &Value, active: Value) -> Value {
    json!({
        "active": result["active"], "productive": result["productive"],
        "limit": result["limit"], "admit": result["admit"], "reason": result["reason"],
        "at": result["at"], "next": result["next"], "metrics": result["metrics"], "active_scopes": active,
    })
}

impl Operation<'_> {
    fn active_scaling_builders(&self, phase: &str) -> Result<Vec<Value>, Failure> {
        self.query(
            "SELECT lease.task_id AS id, lease.actor, node.document,
                    COALESCE(
                        (SELECT recorded_at FROM workflow_working_role_leases staged
                         WHERE staged.task_id = lease.task_id AND staged.role = ?3
                           AND staged.holder = lease.actor ORDER BY generation DESC LIMIT 1),
                        (SELECT claimed_at FROM task_leases ordinary
                         WHERE ordinary.task_id = lease.task_id AND ordinary.owner = lease.actor),
                        ?2
                    ) AS start
             FROM workflow_schedule_phase_leases lease
             JOIN nodes node ON node.id = lease.task_id
             WHERE lease.phase_id = ?1 AND lease.stage = 'build' AND lease.expires_at > ?2
             ORDER BY lease.task_id, lease.actor",
            &[json!(phase), json!(self.now_micros), json!(BUILDER)],
        )
    }

    pub(crate) fn adaptive_build_has_capacity(
        &self,
        task: &str,
        replacing_ordinary_lease: bool,
    ) -> Result<bool, Failure> {
        self.adaptive_build_capacity_except(
            task,
            replacing_ordinary_lease,
            None,
            &mut BTreeMap::new(),
        )
    }

    pub(super) fn adaptive_build_capacity_except(
        &self,
        task: &str,
        replacing_ordinary_lease: bool,
        except: Option<&str>,
        scopes: &mut ActiveBuilderScopes,
    ) -> Result<bool, Failure> {
        let phases = self.query(
            "SELECT limits.phase_id, limits.build_limit, node.document
             FROM workflow_phase_members member
             JOIN workflow_schedule_scaling_limits limits USING (phase_id)
             JOIN nodes node ON node.id = member.task_id
             WHERE member.task_id = ?1 AND limits.phase_id IS NOT ?2",
            &[json!(task), json!(except)],
        )?;
        for phase in phases {
            let id = phase["phase_id"].as_str().ok_or_else(Failure::internal)?;
            let limit = phase["build_limit"]
                .as_u64()
                .ok_or_else(Failure::internal)?;
            if limit == 0 {
                return Ok(false);
            }
            let active = match scopes.entry(id.to_owned()) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(
                    self.active_scaling_builders(id)?
                        .into_iter()
                        .map(|row| {
                            let task = row["id"].as_str().ok_or_else(Failure::internal)?.to_owned();
                            Ok((task, task_scope(&row["document"])?))
                        })
                        .collect::<Result<_, Failure>>()?,
                ),
            };
            let occupants = || {
                active
                    .iter()
                    .filter(|(id, _)| !replacing_ordinary_lease || id != task)
            };
            if occupants().count() as u64 >= limit {
                return Ok(false);
            }
            let scope = task_scope(&phase["document"])?;
            if occupants().any(|(_, participant)| !scaling::compatible(&scope, participant)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn scaling_candidate_available(
        &self,
        phase: &str,
        task: &str,
    ) -> Result<bool, Failure> {
        if !self.static_schedule_has_capacity(task, super::ScheduleStage::Build, false)?
            || !self.adaptive_build_capacity_except(
                task,
                false,
                Some(phase),
                &mut BTreeMap::new(),
            )?
        {
            return Ok(false);
        }
        Ok(self.query(
            "SELECT 1 FROM workflow_phased_coordinator_owners owner
             JOIN workflow_phased_active_builders active ON active.phase_id = owner.phase_id
             WHERE owner.task_id = ?1 AND active.task_id != ?1 AND active.effective_expires_at > ?2 LIMIT 1",
            &[json!(task), json!(self.now_micros)],
        )?.is_empty())
    }

    fn latest_scaling_decision(&self, phase: &str) -> Result<Value, Failure> {
        Ok(self
            .query(
                "SELECT decision, observation, build_limit FROM workflow_schedule_scaling_decisions
             WHERE phase_id = ?1 ORDER BY sequence DESC LIMIT 1",
                &[json!(phase)],
            )?
            .pop()
            .unwrap_or(Value::Null))
    }

    pub(super) fn read_phase_scaling(&self, phase: &str, policy: &Value) -> Result<Value, Failure> {
        self.phase_scaling(phase, policy, None)
    }

    pub(crate) fn record_phase_scaling(&self, phase: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        if self.schedule_phase(phase)?["accepted_at"].is_null() {
            return Err(Failure::new(
                409,
                "workflow scaling requires an accepted phase",
            ));
        }
        let tick: Tick = self.parse()?;
        if tick
            .window
            .is_some_and(|window| !(1..=3600).contains(&window))
            || tick.ttl.is_some_and(|ttl| !(1..=3600).contains(&ttl))
            || tick.budget.is_some_and(|budget| budget > 64)
            || tick.events.len() > MAX_EVENTS
        {
            return Err(Failure::bad_request("invalid workflow scaling settings"));
        }
        self.phase_scaling(phase, &self.schedule_policy(phase)?, Some(tick))
    }

    fn phase_scaling(
        &self,
        phase: &str,
        policy: &Value,
        tick: Option<Tick>,
    ) -> Result<Value, Failure> {
        let row = self.latest_scaling_decision(phase)?;
        let previous = decode(&row, "decision")?;
        let settings = decode(&row, "observation")?;
        let recording = tick.is_some();
        let Tick {
            window,
            ttl,
            budget,
            events,
        } = tick.unwrap_or_default();
        let window = window
            .or(settings["window"].as_u64())
            .unwrap_or(DEFAULT_WINDOW);
        let ttl = ttl.or(settings["ttl"].as_u64()).unwrap_or(DEFAULT_TTL);
        let budget = budget
            .or(settings["budget"].as_u64())
            .unwrap_or(DEFAULT_BUDGET);
        let now = self.now_micros / MICROS;
        let horizon = now.saturating_sub((window + ttl) as i64) * MICROS;
        let ceiling = policy["build_limit"]
            .as_u64()
            .ok_or_else(Failure::internal)?;
        let ceiling = if recording {
            ceiling
        } else {
            ceiling.min(row["build_limit"].as_u64().unwrap_or(1))
        };

        let active = self.active_scaling_builders(phase)?;
        for event in events {
            self.record_scaling_evidence(phase, &active, horizon, event)?;
        }
        let active = active
            .into_iter()
            .map(|assignment| {
                let start = assignment["start"].as_i64().ok_or_else(Failure::internal)? / MICROS;
                Ok(json!({"id": assignment["id"], "actor": assignment["actor"],
                      "scope": task_scope(&assignment["document"])?, "start": start}))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        let mut input = json!({
            "now": now, "window": window, "ttl": ttl, "budget": budget, "ceiling": ceiling,
            "active": active, "ready": self.scaling_ready(phase, policy)?,
            "events": self.scaling_events(phase, horizon)?,
        });
        input["previous"] = previous;
        let mut result = scaling::decide(&input);
        let occupancy = self.schedule_occupancy(phase)?;
        let open = policy["parallelism"]
            .as_u64()
            .ok_or_else(Failure::internal)?
            .saturating_sub(occupancy["active"].as_u64().ok_or_else(Failure::internal)?);
        result["admit"]
            .as_array_mut()
            .ok_or_else(Failure::internal)?
            .truncate(open as usize);
        if recording {
            let limit = result["limit"].as_u64().ok_or_else(Failure::internal)?;
            // The empty queue can restart at one slot when new work arrives.
            let limit = if budget > 0 && result["reason"] == "empty" {
                1
            } else {
                limit
            };
            let observation = decision_records(&input, &mut result, horizon / MICROS);
            self.query(
                "INSERT INTO workflow_schedule_scaling_decisions
                 (phase_id, recorded_at, event_id, build_limit, observation, decision)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    json!(phase),
                    json!(self.now_micros),
                    json!(self.req.event_id),
                    json!(limit),
                    json!(observation.to_string()),
                    json!(result.to_string()),
                ],
            )?;
        }
        Ok(public_decision(&result, input["active"].take()))
    }

    fn record_scaling_evidence(
        &self,
        phase: &str,
        active: &[Value],
        horizon: i64,
        observation: Observation,
    ) -> Result<(), Failure> {
        let invalid = || Failure::bad_request("invalid workflow scaling evidence");
        if !observation.valid() {
            return Err(invalid());
        }
        let Observation {
            id,
            kind,
            digest,
            other,
        } = observation;
        if let Some(already) = self
            .query(
                "SELECT other_task FROM workflow_schedule_scaling_events
             WHERE phase_id = ?1 AND task_id = ?2 AND kind = ?3 AND digest = ?4",
                &[json!(phase), json!(id), json!(kind), json!(digest)],
            )?
            .pop()
        {
            if already["other_task"].as_str() != other.as_deref() {
                return Err(invalid());
            }
            return Ok(());
        }
        let evidence_valid = match other.as_deref() {
            Some(other) if kind == "overlap" => {
                active.iter().any(|row| row["id"] == id)
                    && active.iter().any(|row| row["id"] == other)
            }
            Some(other) => self.recent_builder_overlap(phase, &id, other, horizon)?,
            None => active.iter().any(|row| row["id"] == id),
        };
        if !evidence_valid {
            return Err(invalid());
        }
        self.query(
            "INSERT INTO workflow_schedule_scaling_events
             (phase_id, task_id, kind, digest, other_task, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                json!(phase),
                json!(id),
                json!(kind),
                json!(digest),
                json!(other),
                json!(self.now_micros),
            ],
        )?;
        Ok(())
    }

    fn recent_builder_overlap(
        &self,
        phase: &str,
        left: &str,
        right: &str,
        horizon: i64,
    ) -> Result<bool, Failure> {
        let claims = |task| {
            self.query(
                "SELECT lease.recorded_at AS start, lease.active_until AS end
             FROM workflow_working_lease_fences lease
             JOIN workflow_phase_members member USING (task_id)
             WHERE member.phase_id = ?1 AND lease.task_id = ?2 AND lease.role = ?3
               AND lease.active_until > ?4
             UNION ALL
             SELECT lease.claimed_at, lease.expires_at * 1000000
             FROM task_leases lease JOIN workflow_phase_members member USING (task_id)
             WHERE member.phase_id = ?1 AND lease.task_id = ?2 AND lease.expires_at * 1000000 > ?4
             ORDER BY start DESC LIMIT 1",
                &[json!(phase), json!(task), json!(BUILDER), json!(horizon)],
            )
        };
        match (claims(left)?.pop(), claims(right)?.pop()) {
            (Some(left), Some(right)) => Ok(left["start"].as_i64() < right["end"].as_i64()
                && right["start"].as_i64() < left["end"].as_i64()),
            _ => Ok(false),
        }
    }

    fn scaling_events(&self, phase: &str, horizon: i64) -> Result<Vec<Value>, Failure> {
        let events = self.query(
            "SELECT task_id AS id, kind, digest, other_task AS other,
                    recorded_at / 1000000 AS at, other_task IS NOT NULL AS attributed
             FROM workflow_schedule_scaling_events WHERE phase_id = ?1 AND recorded_at >= ?2
             UNION ALL
             SELECT completion.task_id, 'accepted', completion.event_id, NULL,
                    completion.recorded_at / 1000000, 0
             FROM workflow_phase_members member
             JOIN workflow_working_closeout_completion completion USING (task_id)
             JOIN task_state task USING (task_id)
             WHERE member.phase_id = ?1 AND completion.recorded_at >= ?2
               AND task.completed_at = completion.completed_at
             ORDER BY at DESC, id, kind, digest LIMIT ?3",
            &[json!(phase), json!(horizon), json!(MAX_OBSERVATIONS + 1)],
        )?;
        if events.len() > MAX_OBSERVATIONS {
            return Err(Failure::new(
                413,
                "workflow scaling exceeds the evidence examination bound",
            ));
        }
        Ok(events
            .into_iter()
            .map(|mut event| {
                event["attributed"] = json!(event["attributed"] == 1);
                event
            })
            .collect())
    }
}

fn decision_records(input: &Value, decision: &mut Value, floor: i64) -> Value {
    if let Some(seen) = decision["state"]["seen"].as_array_mut() {
        seen.retain(|event| event["at"].as_i64().is_some_and(|at| at >= floor));
        if seen.len() > MAX_OBSERVATIONS {
            seen.sort_by_key(|event| event["at"].as_i64());
            seen.drain(..seen.len() - MAX_OBSERVATIONS);
        }
    }
    // The phase ledger retains the original event and its first receipt time.
    // Repeat only the examination interval and the tested task IDs here.
    let ready: Vec<_> = input["ready"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|candidate| &candidate["id"])
        .collect();
    let active: Vec<_> = input["active"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|assignment| json!({"id": assignment["id"], "start": assignment["start"]}))
        .collect();
    json!({
        "now": input["now"], "window": input["window"], "ttl": input["ttl"],
        "budget": input["budget"], "ceiling": input["ceiling"], "evidence_from": floor,
        "active": active, "ready": ready,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_receipt_keeps_only_current_evidence_and_compact_observation() {
        let evidence = json!([{"id": "a", "digest": "old", "at": 9}, {"id": "a", "digest": "current", "at": 10}]);
        let input = json!({
            "now": 12, "window": 1, "ttl": 1, "budget": 2, "ceiling": 3,
            "active": [{"id": "a", "start": 1}], "ready": [{"id": "b", "scope": {"files": ["b.rs"]}}],
            "events": evidence, "previous": {"limit": 2}
        });
        let mut decision = json!({"limit": 2, "state": {"seen": evidence, "backoff_until": 15}});
        let observation = decision_records(&input, &mut decision, 10);
        assert_eq!(
            decision["state"]["seen"],
            json!([{"id": "a", "digest": "current", "at": 10}])
        );
        assert_eq!(decision["state"]["backoff_until"], 15);
        assert!(observation.get("events").is_none());
        assert_eq!(observation["evidence_from"], 10);
        assert_eq!(observation["ready"], json!(["b"]));
        assert_eq!(observation["ttl"], 1);
    }
}
