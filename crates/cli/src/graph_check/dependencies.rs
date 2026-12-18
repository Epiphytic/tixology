use std::io::{self, Write};

use clap::{Args, ValueEnum};
use serde_json::{Value, json};

use crate::{CliError, Credentials, Method, Request, failure, input_error, validate_id};

use super::read_graph;

#[derive(Clone, Copy, ValueEnum)]
enum Direction {
    Upstream,
    Downstream,
    Both,
}

impl Direction {
    fn name(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::Downstream => "downstream",
            Self::Both => "both",
        }
    }
}

#[derive(Args)]
#[command(
    after_long_help = "Extract dependency rows with: tix graph dependencies --task TIX --json | jq '.rows[]'"
)]
#[command(group(clap::ArgGroup::new("target").required(true).args(["task","phase"])))]
pub(crate) struct Dependencies {
    /// Print the versioned JSON report (the default).
    #[arg(long)]
    json: bool,
    /// Native tix ID
    #[arg(long)]
    task: Option<String>,
    /// Phase ID
    #[arg(long)]
    phase: Option<String>,
    /// Choose which direction to traverse
    #[arg(long, value_enum, default_value = "upstream")]
    direction: Direction,
    /// Maximum number of relationship hops
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u16).range(1..=8))]
    depth: u16,
    /// Maximum number of rows on this page
    #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    /// Include completed tix for historical inspection
    #[arg(long)]
    include_completed: bool,
    /// Continue the same dependency view
    #[arg(long)]
    cursor: Option<String>,
}

impl Dependencies {
    pub(super) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> Result<(), CliError> {
        for id in self.task.iter().chain(self.phase.iter()) {
            validate_id(id).map_err(input_error)?;
        }
        let body = json!({
            "task":self.task,"phase":self.phase,"direction":self.direction.name(),
            "depth":self.depth,"limit":self.limit,"include_completed":self.include_completed,
            "cursor":self.cursor
        });
        let request = Request::new(
            Method::POST,
            "/graph/dependencies",
            Some(serde_json::to_vec(&body).map_err(failure)?),
        );
        let bytes = read_graph(request, origin, project, credentials)?;
        let report: Value = serde_json::from_slice(&bytes).map_err(failure)?;
        if report["version"] != 1 || !report["rows"].is_array() || !report["target"].is_object() {
            return Err(failure("invalid dependency report"));
        }
        let mut output = io::stdout().lock();
        output.write_all(&bytes).map_err(failure)?;
        if !bytes.ends_with(b"\n") {
            writeln!(output).map_err(failure)?;
        }
        output.flush().map_err(failure)
    }
}
