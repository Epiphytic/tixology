mod learning;
mod render;

use std::{env, path::Path};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use ureq::http::{Method, StatusCode};

use crate::{
    CliError, Credentials, Request, agent, failure, input_error, read_json, response,
    retry::HttpFailure, unknown_outcome, validate_id,
};

pub(crate) use learning::Learn;
type Output<T> = std::result::Result<T, CliError>;

#[derive(Args)]
pub(crate) struct Knowledge {
    /// Text to search across project records
    query: Option<String>,
    #[command(flatten)]
    work: PreviousWork,
    #[command(subcommand)]
    command: Option<KnowledgeCommand>,
}

#[derive(Subcommand)]
enum KnowledgeCommand {
    /// Reread one source with the current signed identity
    Read(Read),
}

#[derive(Args)]
struct Read {
    id: String,
    /// Source type. Auto reads native node IDs, RDF IRIs, and ticket:sequence comments.
    #[arg(long, value_enum, default_value = "auto")]
    kind: Source,
    #[command(flatten)]
    output: Display,
}

#[derive(Clone, Copy, ValueEnum)]
enum Source {
    Auto,
    Memory,
    Suggestion,
    Node,
    History,
    Comment,
    Rdf,
    Phase,
}

#[derive(Args)]
pub(crate) struct List {
    /// Ticket type
    #[arg(long = "type", value_parser = ["bug", "feature", "task", "epic", "chore", "investigation", "decision"])]
    kind: Option<String>,
    /// Current ticket status
    #[arg(long, value_parser = ["open", "blocked", "claimed", "awaiting-review", "reviewing", "held", "accepted", "completed", "resolved"])]
    status: Option<String>,
    /// Native phase ID
    #[arg(long)]
    phase: Option<String>,
    /// Exact priority
    #[arg(long)]
    priority: Option<u8>,
    /// Exact working principal or "me"
    #[arg(long)]
    owner: Option<String>,
    /// Exact repository-relative path in the ticket files
    #[arg(long)]
    file: Option<String>,
    /// Exact discovery value
    #[arg(long)]
    discovery: Option<String>,
    /// Native ID of an unfinished prerequisite
    #[arg(long)]
    blocker: Option<String>,
    /// Current review state
    #[arg(long, value_parser = ["none", "awaiting-review", "reviewing", "held", "accepted"])]
    review: Option<String>,
    /// Minimum age in seconds from the acceptance time
    #[arg(long)]
    older_than_seconds: Option<u32>,
    /// Maximum age in seconds from the acceptance time
    #[arg(long)]
    newer_than_seconds: Option<u32>,
    /// Text in the title, description, or aliases
    #[arg(long)]
    text: Option<String>,
    /// Canonical task branch, including its final slash
    #[arg(long)]
    path: Option<String>,
    /// Continuation from the previous list page
    #[arg(long)]
    cursor: Option<String>,
    /// Maximum results, from 1 to 100
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    #[command(flatten)]
    completion: CompletionFlags,
    #[command(flatten)]
    output: Display,
}

#[derive(Args, Default)]
struct CompletionFlags {
    /// Include completed tickets
    #[arg(long, conflicts_with = "completed_only")]
    include_completed: bool,
    /// Return only completed tickets
    #[arg(long)]
    completed_only: bool,
}

impl CompletionFlags {
    fn selection(&self) -> Option<&'static str> {
        if self.include_completed {
            Some("all")
        } else if self.completed_only {
            Some("completed")
        } else {
            None
        }
    }
}

#[derive(Args)]
pub(crate) struct Search {
    query: String,
    /// Canonical branch, including its final slash
    #[arg(long)]
    path: Option<String>,
    /// First result to return. Use the next offset from the preceding page.
    #[arg(long, default_value_t = 0)]
    offset: u32,
    /// Maximum results, from 1 to 100
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    #[command(flatten)]
    completion: CompletionFlags,
    #[command(flatten)]
    output: Display,
}

#[derive(Args)]
pub(crate) struct PreviousWork {
    /// Native Tix ID
    #[arg(long, group = "selector")]
    ticket: Option<String>,
    /// Native phase ID
    #[arg(long, group = "selector")]
    phase: Option<String>,
    /// Repository-relative path. With --symbol, this resolves duplicate labels.
    #[arg(long)]
    file: Option<String>,
    /// Exact component label
    #[arg(long, group = "selector")]
    component: Option<String>,
    /// Symbol label or a qualified name supplied by the source
    #[arg(long, group = "selector")]
    symbol: Option<String>,
    /// Capability IRI
    #[arg(long, group = "selector")]
    capability: Option<String>,
    /// Exact error signature
    #[arg(long, group = "selector")]
    error_signature: Option<String>,
    /// Use the ticket in the current turn binding (also the default)
    #[arg(long, group = "selector")]
    current_ticket: bool,
    /// Use the nearest readable phase of the ticket in the current turn binding
    #[arg(long, group = "selector")]
    current_phase: bool,
    /// Graph traversal depth, from 0 to 4
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=4))]
    depth: Option<u8>,
    /// Maximum results, from 1 to 100
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    #[command(flatten)]
    output: Display,
}

#[derive(Args, Default)]
#[group(multiple = false)]
struct Display {
    /// Print each source and its first line
    #[arg(long)]
    brief: bool,
    /// Include the applicability and other details returned for each source
    #[arg(long)]
    full: bool,
    /// Print source IDs and their evidence
    #[arg(long)]
    evidence: bool,
    /// Print the complete JSON response
    #[arg(long)]
    json: bool,
}

impl PreviousWork {
    fn selector(&self) -> Option<(&'static str, &str)> {
        [
            ("ticket", self.ticket.as_deref()),
            ("phase", self.phase.as_deref()),
            ("component", self.component.as_deref()),
            ("symbol", self.symbol.as_deref()),
            ("capability", self.capability.as_deref()),
            ("error_signature", self.error_signature.as_deref()),
            ("file", self.file.as_deref()),
        ]
        .into_iter()
        .find_map(|(kind, value)| value.map(|value| (kind, value)))
    }
}

pub(crate) struct Connection<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl<'a> Connection<'a> {
    pub(crate) fn new(origin: &'a str, project: &'a str, credentials: &'a Credentials) -> Self {
        Self {
            origin,
            project,
            credentials,
        }
    }

    fn exchange(&self, request: Request, write: bool) -> Output<Value> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let bytes = response(request, url, self.credentials)
            .map_err(|error| {
                if !write && error.0 == 3 {
                    failure(format!("knowledge read unavailable ({})", error.1))
                } else {
                    error
                }
            })?
            .body_mut()
            .read_to_vec()
            .map_err(failure)?;
        serde_json::from_slice(&bytes).map_err(|error| {
            if write {
                unknown_outcome(error)
            } else {
                failure(error)
            }
        })
    }

    pub(crate) fn get(&self, route: impl Into<String>) -> Output<Value> {
        self.exchange(Request::new(Method::GET, route, None), false)
    }

    fn principal(&self) -> Output<String> {
        self.credentials
            .working_principal(self.project)
            .map_err(input_error)
    }

    fn current_binding(&self, phase: bool, scope_flags: &str) -> Output<Value> {
        let path = env::var_os("TIXOLOGY_TURN_BINDING")
            .ok_or_else(|| input_error(format!("no current turn binding. Supply {scope_flags}")))?;
        let invalid_value = if path.is_empty() {
            Some("an empty value")
        } else if path == "-" {
            Some("'-'")
        } else {
            None
        };
        if let Some(value) = invalid_value {
            return Err(input_error(format!(
                "invalid TIXOLOGY_TURN_BINDING ({value}). Set a turn binding file path or supply {scope_flags}"
            )));
        }
        let bound: Value =
            serde_json::from_slice(&read_json(Path::new(&path)).map_err(input_error)?)
                .map_err(input_error)?;
        agent::validate_execution_binding(&bound, self.origin, self.project, &self.principal()?)?;
        Ok(json!({"ticket":bound["ticket"],"generation":bound["generation"],"phase":phase}))
    }

    pub(crate) fn knowledge(&self, args: Knowledge) -> Output<()> {
        if let Some(KnowledgeCommand::Read(args)) = args.command {
            return self.reread(args);
        }
        let work = args.work;
        if let Some(query) = args.query {
            if work.selector().is_some()
                || work.current_phase
                || work.current_ticket
                || work.depth.is_some()
            {
                return Err(input_error(
                    "supply search text or one previous-work selector",
                ));
            }
            return self.search(Search {
                query,
                path: None,
                offset: 0,
                limit: work.limit,
                completion: CompletionFlags::default(),
                output: work.output,
            });
        }
        self.previous(work, "all")
    }

    pub(crate) fn list(&self, args: List) -> Output<()> {
        let body = json!({
            "type": args.kind, "status": args.status.map(|status| status.replace('-', "_")),
            "phase": args.phase, "priority": args.priority, "owner": args.owner, "file": args.file,
            "discovery": args.discovery, "blocker": args.blocker,
            "review": args.review.map(|review| review.replace('-', "_")),
            "older_than_seconds": args.older_than_seconds, "newer_than_seconds": args.newer_than_seconds,
            "text": args.text, "path": args.path, "cursor": args.cursor, "limit": args.limit,
            "completion": args.completion.selection(),
        });
        let result = self.ticket_list_page(body)?;
        args.output.results(&result, "items")
    }

    pub(crate) fn ticket_list_page(&self, body: Value) -> Output<Value> {
        self.exchange(Request::post("/tasks/list", body), false)
    }

    pub(crate) fn search(&self, args: Search) -> Output<()> {
        let mut body =
            json!({"mode":"unified","query":args.query,"limit":args.limit,"offset":args.offset});
        if let Some(path) = args.path {
            body["scope"] = json!({"path":path});
        }
        if let Some(completion) = args.completion.selection() {
            body["completion"] = json!(completion);
        }
        let result = self.exchange(Request::post("/search", body), false)?;
        args.output.results(&result, "hits")
    }

    pub(crate) fn previous(&self, args: PreviousWork, view: &str) -> Output<()> {
        let mut body = json!({"mode":"previous_work","view":view,"limit":args.limit});
        if let Some((kind, value)) = args.selector() {
            if (args.file.is_some() && !matches!(kind, "file" | "symbol"))
                || args.current_phase
                || args.current_ticket
            {
                return Err(input_error(
                    "supply one selector; --file can qualify --symbol",
                ));
            }
            body["selector"] = json!({"kind":kind,"value":value});
            if kind == "symbol"
                && let Some(file) = &args.file
            {
                body["selector"]["file"] = json!(file);
            }
        } else {
            body["current"] =
                self.current_binding(args.current_phase, "--ticket ID or --phase ID")?;
        }
        if let Some(depth) = args.depth {
            body["depth"] = json!(depth);
        }
        let result = self.exchange(Request::post("/search", body), false)?;
        args.output.results(&result, "items")
    }

    fn reread(&self, args: Read) -> Output<()> {
        let id = &args.id;
        let result = match args.kind {
            Source::Comment => self.comment(id)?,
            Source::Rdf => self.rdf(id)?,
            Source::Auto
                if id.rsplit_once(':').is_some_and(|(ticket, seq)| {
                    validate_id(ticket).is_ok() && seq.parse::<u64>().is_ok()
                }) =>
            {
                self.comment(id)?
            }
            Source::Auto if id.contains(':') => self.rdf(id)?,
            Source::Auto => {
                validate_id(id).map_err(input_error)?;
                match self.get(format!("/memory/{id}")) {
                    Err(error) if status(&error, StatusCode::NOT_FOUND) => {
                        self.get(format!("/nodes/{id}"))?
                    }
                    other => other?,
                }
            }
            kind => {
                validate_id(id).map_err(input_error)?;
                let route = match kind {
                    Source::Memory => format!("/memory/{id}"),
                    Source::Suggestion => format!("/memory/{id}/suggest"),
                    Source::Node => format!("/nodes/{id}"),
                    Source::History => format!("/history/{id}"),
                    Source::Phase => format!("/phases/{id}"),
                    _ => unreachable!("source resolved separately"),
                };
                self.get(route)?
            }
        };
        args.output.record(&result)
    }

    fn comment(&self, id: &str) -> Output<Value> {
        let (ticket, sequence) = id
            .rsplit_once(':')
            .ok_or_else(|| input_error("use ticket:sequence for a comment ID"))?;
        validate_id(ticket).map_err(input_error)?;
        let sequence = sequence
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=9_007_199_254_740_991).contains(n))
            .ok_or_else(|| input_error("invalid comment sequence"))?;
        let result = self.get(format!("/tasks/{ticket}/turns?after={}", sequence - 1))?;
        result["updates"]
            .as_array()
            .and_then(|rows| rows.first())
            .filter(|row| row["sequence"] == sequence && row["comment"].is_string())
            .cloned()
            .ok_or_else(|| failure("comment unavailable"))
    }

    fn rdf(&self, id: &str) -> Output<Value> {
        self.exchange(Request::post("/imports/rdf-neighborhood", json!({
            "root":id,"predicates":[],"direction":"outgoing","depth":0,"page_size":64,"hash_only":false,
        })), false)
    }
}

fn status(error: &CliError, code: StatusCode) -> bool {
    error
        .1
        .downcast_ref::<HttpFailure>()
        .is_some_and(|error| error.status == code)
}

#[cfg(test)]
mod ticket_query_tests {
    use clap::Parser;

    use crate::Options;

    #[test]
    fn parses_ticket_query_filters() {
        Options::try_parse_from([
            "tix",
            "list",
            "--type",
            "bug",
            "--status",
            "blocked",
            "--phase",
            "delivery",
            "--priority",
            "3",
            "--owner",
            "me",
            "--file",
            "src/lib.rs",
            "--discovery",
            "incident",
            "--blocker",
            "prerequisite",
            "--review",
            "none",
            "--older-than-seconds",
            "60",
            "--newer-than-seconds",
            "3600",
            "--text",
            "quartz",
            "--include-completed",
            "--json",
        ])
        .unwrap();
        Options::try_parse_from(["tix", "search", "quartz", "--completed-only", "--json"]).unwrap();
        assert!(
            Options::try_parse_from(["tix", "list", "--completed-only", "--include-completed",])
                .is_err()
        );
    }
}
