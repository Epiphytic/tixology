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

mod compare;
mod dependencies;

#[derive(Subcommand)]
pub(super) enum Command {
    /// Compare two tasks' visible direct depends_on edges and shared producer IDs as JSON
    ///
    /// Inspect task.direct, other.direct and shared. Scoped visibility omits hidden
    /// edges. The two reads are separate snapshots. Inherited phase gates are excluded.
    Compare {
        task: String,
        other: String,
        /// Include completed targets and prerequisites
        #[arg(long)]
        include_completed: bool,
    },
    /// Print bounded upstream or downstream dependencies as JSON
    Dependencies(dependencies::Dependencies),
    /// Submit a reviewed dependency edit for independent approval
    ///
    /// Preview with tix graph check --proposed FILE --json and copy dependency_revision.
    /// Supply 1 to 100 distinct depends_on changes for one ordinary open, unassigned,
    /// unleased task outside managed workflows and phases. Set dependencies before
    /// claim. A dependency edit on a claimed task returns HTTP 409 from graph suggest.
    /// For an authorized claimed dependency edit, use POST /edges with revision. The lease
    /// holder supplies token. An authorized delegation-chain writer omits token. A separate writer
    /// with approval rights reviews the proposal and runs tix approve ID.
    Suggest {
        /// Same changes file as graph check, or - for standard input
        #[arg(long)]
        proposed: PathBuf,
        /// Exact dependency_revision from the preview
        #[arg(long)]
        expected_revision: String,
    },
    /// Check completion of the current graph and an optional hypothetical edit
    #[command(
        after_long_help = "Read the current outcome with: tix graph check --json | jq -r '.current.outcome'"
    )]
    Check {
        /// JSON request body with hypothetical changes, or - for standard input
        #[arg(long)]
        proposed: Option<PathBuf>,
        /// Skip N findings in each assessment (64 per page). Visibility refers to
        /// read scope. Paging requires --expected-revision. Repeat against an
        /// unchanged graph using next_findings_offset.
        #[arg(long, requires = "expected_revision")]
        findings_offset: Option<u32>,
        /// Copy findings_revision from the preceding page. On HTTP 409 restart
        /// without paging flags. A snapshot_limit report cannot be paged.
        #[arg(long, requires = "findings_offset")]
        expected_revision: Option<String>,
        /// Print the versioned JSON report
        #[arg(long, conflicts_with = "brief")]
        json: bool,
        /// Print a brief report (the default, including when redirected)
        #[arg(long)]
        brief: bool,
    },
}

#[derive(Deserialize)]
struct Report {
    version: u64,
    findings_revision: Option<String>,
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
    next_findings_offset: Option<u32>,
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
    revision: Option<&str>,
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
                "{label} graph is {outcome} (snapshot limit exceeded, paging unavailable, use graph dependencies --task ID)"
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
        if let (Some(offset), Some(revision)) = (assessment.next_findings_offset, revision) {
            writeln!(
                output,
                "  More findings available with --findings-offset {offset} --expected-revision {revision}"
            )?;
        } else {
            writeln!(output, "  More findings omitted")?;
        }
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
        let (proposed, findings_offset, expected_revision, json) = match self {
            Self::Check {
                proposed,
                findings_offset,
                expected_revision,
                json,
                ..
            } => (proposed, findings_offset, expected_revision, json),
            Self::Compare {
                task,
                other,
                include_completed,
            } => {
                let report = compare::report(&task, &other, include_completed, |body| {
                    let request = Request::post("/graph/dependencies", body);
                    let bytes = read_graph(request, origin, project, credentials)?;
                    serde_json::from_slice(&bytes).map_err(failure)
                })?;
                return writeln!(io::stdout().lock(), "{report}").map_err(failure);
            }
            Self::Dependencies(args) => return args.run(origin, project, credentials),
            Self::Suggest {
                proposed,
                expected_revision,
            } => {
                if expected_revision.len() != 64
                    || !expected_revision
                        .bytes()
                        .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
                {
                    return Err(input_error(
                        "copy dependency_revision from tix graph check --proposed FILE --json",
                    ));
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Edit {
                    changes: Vec<serde_json::Value>,
                }
                let input: Edit =
                    serde_json::from_slice(&read_json(&proposed).map_err(input_error)?)
                        .map_err(input_error)?;
                let body = serde_json::to_vec(&serde_json::json!({
                    "kind":"dependency_edit","changes":input.changes,
                    "expected_revision":expected_revision
                }))
                .map_err(input_error)?;
                if body.len() > crate::MAX_BODY {
                    return Err(input_error("dependency proposal exceeds 64 KiB"));
                }
                let request = Request::new(Method::POST, "/proposals", Some(body));
                let url = request.url(origin, project).map_err(input_error)?;
                return crate::send(request, url, credentials);
            }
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
        let body = if let Some(offset) = findings_offset {
            let mut input: serde_json::Value =
                serde_json::from_slice(&body).map_err(input_error)?;
            let object = input.as_object_mut().ok_or_else(|| {
                input_error("proposed graph needs an object with a changes array")
            })?;
            if object.contains_key("findings_offset") || object.contains_key("expected_revision") {
                return Err(input_error("set paging options only once"));
            }
            object.insert("findings_offset".into(), offset.into());
            object.insert("expected_revision".into(), expected_revision.into());
            serde_json::to_vec(&input).map_err(input_error)?
        } else {
            body
        };
        let request = Request::new(Method::POST, "/graph/check", Some(body));
        let result = read_graph(request, origin, project, credentials)?;
        let stdout = io::stdout();
        render_report(&mut stdout.lock(), &result, json)
    }
}

fn render_report(output: &mut impl Write, result: &[u8], json: bool) -> Result<(), CliError> {
    let report: Report = serde_json::from_slice(result).map_err(failure)?;
    if report.version != 1 {
        return Err(failure("unsupported graph report version"));
    }
    if json {
        output.write_all(result).map_err(failure)?;
        if !result.ends_with(b"\n") {
            writeln!(output).map_err(failure)?;
        }
    } else {
        write_assessment(
            output,
            "Current",
            &report.current,
            report.findings_revision.as_deref(),
        )
        .map_err(failure)?;
        if let Some(proposed) = &report.proposed {
            write_assessment(
                output,
                "Proposed",
                proposed,
                report.findings_revision.as_deref(),
            )
            .map_err(failure)?;
        }
    }
    output.flush().map_err(failure)?;
    report.proposed.unwrap_or(report.current).outcome.result()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggestion_needs_the_reviewed_revision() {
        use clap::Parser;
        let args = ["tix", "graph", "suggest", "--proposed", "edit.json"];
        assert!(crate::Options::try_parse_from(args).is_err());
        assert!(
            crate::Options::try_parse_from(
                args.into_iter()
                    .chain(["--expected-revision", &"a".repeat(64)])
            )
            .is_ok()
        );
    }

    #[test]
    fn findings_offset_is_accepted() {
        use clap::Parser;
        let args = ["tix", "graph", "check", "--findings-offset", "64"];
        assert!(crate::Options::try_parse_from(args).is_err());
        crate::Options::try_parse_from(
            args.into_iter()
                .chain(["--expected-revision", &"a".repeat(64)]),
        )
        .unwrap();
    }

    #[test]
    fn ux_stage_one_graph_preserves_output_and_exit_codes() {
        for (outcome, code) in [
            ("feasible", 0),
            ("conditional", 0),
            ("unknown", 4),
            ("infeasible", 5),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({
                "version": 1, "current": {"outcome":outcome,"visibility":"full","findings":[]},
                "proposed": null
            }))
            .unwrap();
            let mut json = Vec::new();
            let mut brief = Vec::new();
            assert_eq!(
                render_report(&mut json, &body, true)
                    .err()
                    .map_or(0, |err| err.0),
                code
            );
            assert_eq!(
                render_report(&mut brief, &body, false)
                    .err()
                    .map_or(0, |err| err.0),
                code
            );
            assert_eq!(json, [body, b"\n".to_vec()].concat());
            assert_eq!(
                brief,
                format!("Current graph is {outcome} (full visibility)\n").into_bytes()
            );
        }
    }
}

#[cfg(test)]
mod compare_tests;
