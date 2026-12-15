use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::Subcommand;
use serde::Deserialize;

use crate::{
    CliError, Credentials, Method, Request, failure, http_bytes, http_exchange, input_error,
    read_json, recover_http,
};

mod dependencies;

#[derive(Subcommand)]
pub(super) enum Command {
    /// Print bounded upstream or downstream dependencies as JSON
    Dependencies(dependencies::Dependencies),
    /// Check completion of the current graph and an optional hypothetical edit
    Check {
        /// JSON request body with hypothetical changes, or - for standard input
        #[arg(long)]
        proposed: Option<PathBuf>,
        /// Print the versioned JSON report
        #[arg(long, conflicts_with = "brief")]
        json: bool,
        /// Print a brief report (the default)
        #[arg(long)]
        brief: bool,
    },
}

#[derive(Deserialize)]
struct Report {
    version: u64,
    current: Assessment,
    proposed: Option<Assessment>,
}

#[derive(Deserialize)]
struct Assessment {
    outcome: Outcome,
    visibility: String,
    reason: Option<String>,
    findings: Vec<Finding>,
    #[serde(default)]
    findings_truncated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Feasible,
    Conditional,
    Unknown,
    Infeasible,
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Feasible => "feasible",
            Self::Conditional => "conditional",
            Self::Unknown => "unknown",
            Self::Infeasible => "infeasible",
        }
    }

    fn result(&self) -> std::result::Result<(), CliError> {
        match self {
            Self::Feasible | Self::Conditional => Ok(()),
            Self::Unknown => Err((4, "graph solvability is unknown".into())),
            Self::Infeasible => Err((5, "the graph has infeasible milestones".into())),
        }
    }
}

#[derive(Deserialize)]
struct Finding {
    milestone: String,
    outcome: Outcome,
    witness: Witness,
    repair_options: Vec<String>,
}

#[derive(Deserialize)]
struct Witness {
    cycle: Vec<String>,
    unreachable: Vec<String>,
    assumptions: Vec<Assumption>,
    truncated: bool,
}

#[derive(Deserialize)]
struct Assumption {
    fact: String,
    kind: String,
}

fn write_assessment(
    output: &mut impl Write,
    label: &str,
    assessment: &Assessment,
) -> io::Result<()> {
    let outcome = assessment.outcome.label();
    match assessment.reason.as_deref() {
        Some("root_task_read_required") => {
            writeln!(
                output,
                "{label} graph is {outcome} (project-wide task read required)"
            )?;
        }
        Some("snapshot_limit") => {
            writeln!(
                output,
                "{label} graph is {outcome} (snapshot limit exceeded)"
            )?;
        }
        _ => writeln!(
            output,
            "{label} graph is {outcome} ({} visibility)",
            assessment.visibility
        )?,
    }
    for finding in &assessment.findings {
        let witness = &finding.witness;
        writeln!(
            output,
            "  {} is {}",
            finding.milestone,
            finding.outcome.label()
        )?;
        if !witness.cycle.is_empty() {
            writeln!(output, "    Cycle through {}", witness.cycle.join(" -> "))?;
        }
        if !witness.unreachable.is_empty() {
            writeln!(output, "    Unreachable {}", witness.unreachable.join(", "))?;
        }
        for assumption in &witness.assumptions {
            writeln!(
                output,
                "    Wait or evidence required for {} ({})",
                assumption.fact, assumption.kind
            )?;
        }
        for option in &finding.repair_options {
            let option = match option.as_str() {
                "review_cycle_requirements" => "Review the requirements in the cycle",
                "provide_valid_alternative" => "Provide a valid alternative completion route",
                "review_missing_completion_route" => "Review how to produce the missing milestone",
                "obtain_missing_evidence" => "Obtain the missing evidence",
                "satisfy_recorded_wait" => "Satisfy the recorded wait",
                other => other,
            };
            writeln!(output, "    {option}")?;
        }
        if witness.truncated {
            writeln!(output, "    More witness facts omitted")?;
        }
    }
    if assessment.findings_truncated {
        writeln!(output, "  More findings omitted")?;
    }
    Ok(())
}

impl Command {
    pub(super) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> std::result::Result<(), CliError> {
        let (proposed, json) = match self {
            Self::Check {
                proposed,
                json,
                brief: _,
            } => (proposed, json),
            Self::Dependencies(args) => return args.run(origin, project, credentials),
        };
        let body = match proposed {
            Some(path) => {
                let body = read_json(&path).map_err(input_error)?;
                let parsed: serde_json::Value =
                    serde_json::from_slice(&body).map_err(input_error)?;
                if !parsed
                    .get("changes")
                    .is_some_and(serde_json::Value::is_array)
                {
                    return Err(input_error("proposed graph needs a changes array"));
                }
                body
            }
            None => b"{}".to_vec(),
        };
        let request = Request::new(Method::POST, "/graph/check", Some(body));
        let result = read_graph(request, origin, project, credentials)?;
        let report: Report = serde_json::from_slice(&result).map_err(failure)?;
        if report.version != 1 {
            return Err(failure("unsupported graph report version"));
        }
        let mut output = io::stdout().lock();
        if json {
            output.write_all(&result).map_err(failure)?;
            if !result.ends_with(b"\n") {
                writeln!(output).map_err(failure)?;
            }
        } else {
            write_assessment(&mut output, "Current", &report.current).map_err(failure)?;
            if let Some(proposed) = &report.proposed {
                write_assessment(&mut output, "Proposed", proposed).map_err(failure)?;
            }
        }
        output.flush().map_err(failure)?;
        report.proposed.unwrap_or(report.current).outcome.result()
    }
}

fn read_graph(
    request: Request,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Result<Vec<u8>, CliError> {
    let url = request.url(origin, project).map_err(input_error)?;
    recover_http(
        &request,
        &url,
        credentials,
        http_bytes,
        &mut |request, url, deadline, retrying| {
            http_exchange(request, url, credentials, deadline, retrying)
        },
    )
    .map_err(|(code, error)| (if code == 3 { 1 } else { code }, error))
}
