use serde_json::{Value, json};
use std::collections::BTreeSet;

use crate::{CliError, failure, input_error, validate_id};

const LIMIT: usize = 100;
const MAX_ROWS: usize = 512;

fn invalid() -> CliError {
    failure(
        "incomplete or inconsistent dependency view. Retry or inspect each task with tix graph dependencies --task ID",
    )
}

fn direct(
    task: &str,
    history: bool,
    read: &mut impl FnMut(Value) -> Result<Value, CliError>,
) -> Result<(String, BTreeSet<String>), CliError> {
    let mut direct = BTreeSet::new();
    let mut visibility = None;
    let mut cursor = None;
    let mut seen = BTreeSet::new();
    let mut count = 0;
    loop {
        let page = read(
            json!({"task":task,"direction":"upstream","depth":1,"limit":LIMIT,"include_completed":history,"cursor":cursor}),
        )?;
        let scope = page["visibility"].as_str().ok_or_else(invalid)?;
        if page["version"] != 1
            || page["target"]["kind"] != "task"
            || page["target"]["id"] != task
            || page["direction"] != "upstream"
            || page["depth"] != 1
            || page["include_completed"] != history
            || page["truncated"] != false
            || !matches!(scope, "scoped" | "complete")
            || visibility.get_or_insert_with(|| scope.to_owned()) != scope
        {
            return Err(invalid());
        }
        let rows = page["rows"].as_array().ok_or_else(invalid)?;
        count += rows.len();
        if rows.len() > LIMIT || count > MAX_ROWS || (cursor.is_some() && rows.is_empty()) {
            return Err(invalid());
        }
        for row in rows {
            if row["depth"] != 1
                || row["consumer"]["kind"] != "task"
                || row["consumer"]["id"] != task
            {
                return Err(invalid());
            }
            match row["kind"].as_str() {
                Some("shared_prerequisite" | "inherited_phase_gate") => continue,
                Some("depends_on") if row["producer"]["kind"] == "task" => {
                    let id = row["producer"]["id"].as_str().ok_or_else(invalid)?;
                    validate_id(id).map_err(|_| invalid())?;
                    if !direct.insert(id.to_owned()) {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
        }
        match page.get("next_cursor") {
            Some(Value::Null) => return Ok((scope.to_owned(), direct)),
            Some(Value::String(next))
                if rows.len() == LIMIT
                    && count < MAX_ROWS
                    && !next.is_empty()
                    && next.len() <= 128
                    && seen.insert(next.clone()) =>
            {
                cursor = Some(next.clone());
            }
            _ => return Err(invalid()),
        }
    }
}

pub(super) fn report(
    task: &str,
    other: &str,
    history: bool,
    mut read: impl FnMut(Value) -> Result<Value, CliError>,
) -> Result<Value, CliError> {
    validate_id(task).map_err(input_error)?;
    validate_id(other).map_err(input_error)?;
    let (visibility, left) = direct(task, history, &mut read)?;
    let (scope, right) = direct(other, history, &mut read)?;
    if visibility != scope {
        return Err(invalid());
    }
    let shared: Vec<_> = left.intersection(&right).collect();
    Ok(
        json!({"version":1,"visibility":visibility,"include_completed":history,
        "task":{"id":task,"direct":left},"other":{"id":other,"direct":right},"shared":shared}),
    )
}
