use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::Args;
use serde_json::{Value, json};
use ureq::http::StatusCode;

use super::{Connection, Output, render, status};
use crate::{Request, failure, input_error, read_json, validate_id};

#[derive(Args)]
pub(crate) struct Duplicates {
    /// Readable native ticket ID
    #[arg(required_unless_present = "proposed", conflicts_with = "proposed")]
    ticket: Option<String>,
    /// Read a proposed title and document from JSON, or - for standard input
    #[arg(long, value_name = "FILE")]
    proposed: Option<PathBuf>,
    /// Include completed and resolved tickets
    #[arg(long)]
    include_completed: bool,
    /// Maximum suggestions, from 1 to 50
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=50))]
    limit: u32,
    /// Print ranked suggestions and their structured reasons in JSON
    #[arg(long)]
    json: bool,
}

impl Connection<'_> {
    pub(crate) fn duplicates(&self, args: Duplicates) -> Output<()> {
        let mut body = json!({"limit": args.limit, "include_completed": args.include_completed});
        if let Some(ticket) = &args.ticket {
            validate_id(ticket).map_err(input_error)?;
            body["ticket"] = json!(ticket);
        }
        if let Some(path) = &args.proposed {
            let bytes = read_json(path).map_err(input_error)?;
            body["proposed"] = serde_json::from_slice(&bytes).map_err(input_error)?;
        }
        let report = self.exchange(Request::post("/tasks/duplicates", body), false).map_err(|error| {
            if status(&error, StatusCode::NOT_FOUND) && error.1.to_string().contains("route not found") {
                failure("The service does not support duplicate suggestions. Upgrade the service and retry.")
            } else {
                error
            }
        })?;
        let mut out = io::stdout().lock();
        if args.json {
            return render::json(&mut out, &report);
        }
        let matches = report["matches"]
            .as_array()
            .ok_or_else(|| failure("invalid duplicate suggestions response"))?;
        if matches.is_empty() {
            writeln!(out, "No readable duplicate candidates matched.").map_err(failure)?;
        }
        for item in matches {
            let title = item["title"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .map(|ch| if ch.is_control() { ' ' } else { ch })
                .take(140)
                .collect::<String>();
            let reasons = item["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|reason| reason["kind"].as_str())
                .map(|reason| reason.replace('_', " "))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                out,
                "{} · {} · {title}",
                item["id"].as_str().unwrap_or_default(),
                item["score"]
            )
            .map_err(failure)?;
            writeln!(out, "  {reasons}").map_err(failure)?;
        }
        if report["truncated"] == Value::Bool(true) {
            writeln!(
                out,
                "The result is limited. Use --json for the ranked candidates and reasons."
            )
            .map_err(failure)?;
        }
        Ok(())
    }
}
