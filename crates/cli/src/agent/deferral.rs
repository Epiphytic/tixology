use super::*;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Args)]
pub(crate) struct Defer {
    #[command(flatten)]
    update: Update,
    /// Future RFC 3339 timestamp with a UTC offset and whole seconds
    #[arg(long, value_parser = timestamp)]
    until: i64,
}

#[derive(Args)]
pub(crate) struct Update {
    /// Native ticket ID
    id: String,
    /// Reason for the deferral or early return to the queue
    #[arg(long, value_parser = reason)]
    reason: String,
    /// Compare against a known deferral sequence without rereading it
    #[arg(long)]
    expected_sequence: Option<i64>,
    /// Reuse this operation key when recovering a prior request
    #[arg(long, requires = "expected_sequence")]
    operation_key: Option<String>,
}

fn timestamp(value: &str) -> std::result::Result<i64, String> {
    if value.ends_with("-00:00") {
        return Err("use a known UTC offset".into());
    }
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .filter(|value| value.nanosecond() == 0 && value.unix_timestamp() >= 0)
        .map(OffsetDateTime::unix_timestamp)
        .ok_or_else(|| "use an RFC 3339 timestamp with a UTC offset and whole seconds".into())
}

fn reason(value: &str) -> std::result::Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err("give a reason of 1 to 1024 bytes without control characters".into());
    }
    Ok(value.to_owned())
}

pub(super) fn defer(client: &Client<'_>, args: Defer) -> Output<()> {
    change(client, args.update, Some(args.until))
}

pub(super) fn undefer(client: &Client<'_>, args: Update) -> Output<()> {
    change(client, args, None)
}

fn change(client: &Client<'_>, args: Update, until: Option<i64>) -> Output<()> {
    validate_id(&args.id).map_err(input_error)?;
    let sequence = match args.expected_sequence {
        Some(sequence) => sequence,
        None => client.query(Request::new(
            Method::GET,
            format!("/tasks/{}/deferral", args.id),
            None,
        ))?["sequence"]
            .as_i64()
            .ok_or_else(|| failure("invalid task deferral sequence"))?,
    };
    if !(0..9_007_199_254_740_991).contains(&sequence) {
        return Err(input_error("invalid task deferral sequence"));
    }
    let operation = match args.operation_key {
        Some(operation) => {
            validate_id(&operation).map_err(input_error)?;
            operation
        }
        None => crate::auth::signing_inputs()?.1,
    };
    let action = if until.is_some() { "defer" } else { "undefer" };
    let route = format!("/tasks/{}/{action}", args.id);
    let reply = client.query(Request::post(route, json!({
        "expected_sequence":sequence,"operation_key":operation,"until":until,"reason":args.reason
    })))?;
    if reply["task_id"] != args.id
        || reply["sequence"] != sequence + 1
        || reply["deferred_until"] != json!(until)
        || reply["reason"] != args.reason
    {
        return Err(unknown_outcome(
            "task deferral receipt differs from the request",
        ));
    }
    print_json(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_equivalent_offsets_and_rejects_ambiguous_times() {
        assert_eq!(
            timestamp("2026-12-15T16:30:00Z"),
            timestamp("2026-12-15T08:30:00-08:00")
        );
        for invalid in [
            "2026-12-15",
            "2026-12-15T16:30:00",
            "2026-12-15T16:30:00-00:00",
            "2026-12-15T16:30:00.25Z",
            "tomorrow",
        ] {
            assert!(timestamp(invalid).is_err(), "{invalid}");
        }
    }
}
