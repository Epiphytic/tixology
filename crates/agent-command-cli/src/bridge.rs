mod executor;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Args;
use serde_json::json;

use crate::checks::{Record, State};
use crate::policy::Policy;
use crate::{
    Result, Transition, invalid, operation_id, post_transition, print, read_result,
    transport::Broker,
};

use executor::{Fence, Outcome, Prepared};

const INVALID_CHOICE: &str = "executor rejected invalid command choice";

#[derive(Args)]
pub(crate) struct Options {
    #[arg(value_parser = operation_id)]
    operation: String,
    #[arg(long)]
    executor: PathBuf,
    #[arg(long)]
    definition: PathBuf,
    #[arg(long)]
    state: PathBuf,
    #[arg(long)]
    recover: bool,
}

pub(crate) fn execute(
    policy: Policy,
    directory: PathBuf,
    timeout: Duration,
    options: Options,
) -> Result<()> {
    let prepared = Prepared::load(&policy, &options)?;
    let broker = Broker::new(policy, directory, timeout)?;
    let record = execute_prepared(&broker, &options.operation, &prepared)?;
    let result = record.result.as_deref().filter(|result| {
        matches!(
            *result,
            "executor succeeded" | "executor failed" | "executor outcome unknown" | INVALID_CHOICE
        )
    });
    print(
        &json!({"operation": record.operation, "version": record.version, "state": record.state, "result": result}),
    )
}

fn execute_prepared(broker: &Broker, operation: &str, prepared: &Prepared) -> Result<Record> {
    let _admission = prepared.lock_admission()?;
    let mut current = read_result(broker, operation)?;
    prepared.check_journal(&broker.policy, &current)?;
    if prepared.recover {
        if !matches!(
            current.state,
            State::Running | State::CancelRequested | State::OutcomeUnknown
        ) {
            return Err(invalid("broker state does not permit executor recovery"));
        }
    } else {
        if !before_expiry(&current)? {
            return Err(invalid("broker command has expired"));
        }
        if !matches!(current.state, State::Submitted | State::Accepted) {
            return Err(invalid(
                "broker state does not permit starting the executor",
            ));
        }
        if !prepared.allows_choice(&broker.policy, &current.payload) {
            return advance(
                broker,
                &current,
                "reject",
                State::Rejected,
                Some(INVALID_CHOICE),
                None,
            );
        }
        if current.state == State::Submitted {
            current = advance(broker, &current, "accept", State::Accepted, None, None)?;
        }
        if current.state != State::Accepted || !before_expiry(&current)? {
            return Err(invalid(
                "broker state does not permit starting the executor",
            ));
        }
        current = advance(broker, &current, "run", State::Running, None, None)?;
        current = refresh(broker, &current)?;
        if current.state != State::Running || !before_expiry(&current)? {
            return complete(broker, current, Outcome::Failed);
        }
    }

    let mut fence_record = current.clone();
    let completed = prepared.run(&broker.policy, &current, || {
        // Any failed read or invalid transition breaks the local execution fence.
        let Ok(record) = refresh(broker, &fence_record) else {
            return Fence::Lost;
        };
        let fence = match record.state {
            State::Running if matches!(before_expiry(&record), Ok(true)) => Fence::Live,
            State::CancelRequested if matches!(before_expiry(&record), Ok(true)) => Fence::Cancel,
            _ => Fence::Lost,
        };
        fence_record = record;
        fence
    });
    if prepared.recover && current.state == State::OutcomeUnknown && !projected_unknown(&current) {
        return completed
            .map(|_| current)
            .ok_or_else(|| invalid("executor recovery did not complete"));
    }
    if prepared.recover && completed.is_none() {
        return Err(invalid("executor recovery did not complete"));
    }
    let outcome = completed.unwrap_or(Outcome::Unknown);
    current = refresh(broker, &fence_record)?;
    complete(broker, current, outcome)
}

fn refresh(broker: &Broker, current: &Record) -> Result<Record> {
    let record = read_result(broker, &current.operation)?;
    if projected_unknown(current)
        && record.state == State::OutcomeUnknown
        && record.result.is_some()
        && current.version.checked_add(1) == Some(record.version)
    {
        record.check_snapshot(current)?;
    } else {
        record.check_follow(current)?;
    }
    Ok(record)
}

fn projected_unknown(record: &Record) -> bool {
    record.state == State::OutcomeUnknown && record.result.is_none()
}

fn before_expiry(record: &Record) -> Result<bool> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() < u128::from(record.expires_at))
}

fn complete(broker: &Broker, current: Record, outcome: Outcome) -> Result<Record> {
    if current.state.terminal() && !projected_unknown(&current) {
        return Ok(current);
    }
    if projected_unknown(&current) || !before_expiry(&current)? || outcome == Outcome::Unknown {
        return advance(
            broker,
            &current,
            "unknown",
            State::OutcomeUnknown,
            Some("executor outcome unknown"),
            None,
        );
    }
    if !matches!(current.state, State::Running | State::CancelRequested) {
        return Err(invalid(
            "broker state does not permit recording an executor result",
        ));
    }
    let outcome = if current.state == State::CancelRequested {
        Outcome::Failed
    } else {
        outcome
    };
    let (state, detail, success) = match outcome {
        Outcome::Succeeded => (State::Succeeded, "executor succeeded", true),
        Outcome::Failed => (State::Failed, "executor failed", false),
        Outcome::Unknown => unreachable!("unknown outcomes are handled above"),
    };
    advance(
        broker,
        &current,
        "finish",
        state,
        Some(detail),
        Some(success),
    )
}

fn advance(
    broker: &Broker,
    previous: &Record,
    action: &str,
    state: State,
    detail: Option<&str>,
    success: Option<bool>,
) -> Result<Record> {
    let spec = Transition {
        operation: previous.operation.clone(),
        version: previous.version,
        digest: previous.digest.clone(),
    };
    post_transition(
        broker,
        spec,
        action,
        &[state],
        detail,
        success,
        Some(previous),
    )
}

#[cfg(test)]
mod tests;
