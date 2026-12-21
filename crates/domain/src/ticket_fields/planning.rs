//! Planning describes scope. It is independent of acceptance, progress and leases.
use super::*;

pub const FIELD: &str = "planning_maturity";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Maturity {
    Captured,
    Unscoped,
    Scoping,
    Scoped,
    Executable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Outcome,
    Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Planning {
    pub version: u8,
    pub maturity: Maturity,
    pub kind: Kind,
}

impl Planning {
    pub fn parse(value: &Value) -> Option<Self> {
        let plan = Self::deserialize(value).ok()?;
        (plan.version == 1 && (plan.maturity != Maturity::Executable || plan.kind == Kind::Action))
            .then_some(plan)
    }
}

pub(crate) fn validate(document: &Value, previous: Option<&Value>) -> Result<(), Failure> {
    let old = previous.and_then(|p| p.get(FIELD));
    match document.get(FIELD) {
        None if old.is_none() => Ok(()),
        None => Err(Failure::bad_request(
            "keep explicit planning metadata when replacing a task document",
        )),
        Some(value)
            if previous.is_some_and(|p| {
                old == Some(value) && p.get(VERSION_KEY) == document.get(VERSION_KEY)
            }) =>
        {
            Ok(())
        }
        Some(value)
            if !matches!(schema(document), Schema::Unsupported(_))
                && Planning::parse(value).is_some() =>
        {
            Ok(())
        }
        _ => Err(Failure::bad_request(
            "expected planning v1 with kind and maturity. Only an action can be executable",
        )),
    }
}

impl crate::Operation<'_> {
    pub(crate) fn notify_planning_promotion(
        &self,
        id: &str,
        previous: &Value,
        document: &Value,
    ) -> Result<(), Failure> {
        if previous.get(FIELD).is_some()
            && previous.get(FIELD) != document.get(FIELD)
            && document[FIELD]["maturity"] == "executable"
        {
            self.query(
                "INSERT INTO task_queue_dirty (task_id) VALUES (?1) ON CONFLICT DO NOTHING",
                &[serde_json::json!(id)],
            )?;
            self.query("INSERT INTO workflow_dispatch_dirty (task_id) SELECT task_id FROM task_workflow_pins WHERE task_id = ?1 ON CONFLICT DO NOTHING",&[serde_json::json!(id)])?;
        }
        Ok(())
    }

    pub(crate) fn validate_planning_change(
        &self,
        id: &str,
        previous: &Value,
        document: &Value,
    ) -> Result<(), Failure> {
        validate(document, Some(previous))?;
        if previous.get(FIELD) != document.get(FIELD)
            && previous
                .get(FIELD)
                .is_none_or(|old| old["maturity"] == "executable")
            && document[FIELD]["maturity"] != "executable"
            && (self.active_work_lease(id)?.is_some()
                || self.workflow_pin(id)?.is_some()
                || self.detached_review_blocks_claim(id)?)
        {
            return Err(Failure::new(
                409,
                "cannot regress planning during active work, detached review or a pinned workflow",
            ));
        }
        Ok(())
    }
}

// Match Planning::parse in queue queries before paging. Untagged tasks retain
// their original eligibility. Malformed opt-ins must never enable a claim.
macro_rules! executable {
    ($doc:literal) => {
        concat!(
            "(json_type(",
            $doc,
            ", '$.planning_maturity') IS NULL OR (",
            "json_type(",
            $doc,
            ", '$.planning_maturity.version') = 'integer' AND ",
            "json_extract(",
            $doc,
            ", '$.planning_maturity.version') = 1 AND ",
            "json_extract(",
            $doc,
            ", '$.planning_maturity.kind') = 'action' AND ",
            "json_extract(",
            $doc,
            ", '$.planning_maturity.maturity') = 'executable' AND ",
            "(json_type(",
            $doc,
            ", '$.ticket_schema_version') IS NULL OR ",
            "(json_type(",
            $doc,
            ", '$.ticket_schema_version') = 'integer' AND ",
            "json_extract(",
            $doc,
            ", '$.ticket_schema_version') = 1)) AND ",
            "(SELECT count(*) FROM json_each(",
            $doc,
            ", '$.planning_maturity')) = 3))"
        )
    };
}
pub(crate) use executable;
