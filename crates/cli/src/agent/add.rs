use super::*;
use serde::Serialize;
use tixology::execution_capabilities::{ExecutionRequirements, deserialize_optional_requirements};

const MAX_DESCRIPTION: usize = 16 * 1024;
const KINDS: [&str; 7] = [
    "bug",
    "feature",
    "task",
    "epic",
    "chore",
    "investigation",
    "decision",
];

#[derive(Args)]
pub(crate) struct CaptureArgs {
    /// Finding title, or - to read a JSON finding from standard input
    title: String,
    /// Parent tix ID. A bound turn defaults to its own tix
    #[arg(long)]
    parent: Option<String>,
    /// Attach evidence to an existing writable tix
    #[arg(long, conflicts_with_all = ["parent", "priority", "kind", "secret_reference", "execution_requirements"])]
    attach: Option<String>,
    /// Commit only if the parent or attachment target still has this version
    #[arg(long)]
    expected_version: Option<i64>,
    /// Finding type
    #[arg(long = "kind", value_parser = clap::builder::PossibleValuesParser::new(KINDS))]
    kind: Option<String>,
    /// Set the execution requirements for the new ticket
    #[arg(long, value_name = "JSON", value_parser = crate::parse_capability_map::<ExecutionRequirements>)]
    execution_requirements: Option<ExecutionRequirements>,
    /// Description text
    #[arg(long, conflicts_with = "stdin")]
    description: Option<String>,
    /// Read description text from standard input
    #[arg(long)]
    stdin: bool,
    /// Priority. Defaults to the authorized parent priority
    #[arg(long)]
    priority: Option<u8>,
    /// Add a named logical secret reference. Can be repeated.
    #[arg(long)]
    secret_reference: Vec<String>,
    /// Repeat with the same key and inputs to recover an existing capture
    #[arg(long, visible_alias = "key")]
    idempotency_key: Option<String>,
    /// Check the authorized result without writing it
    #[arg(long)]
    dry_run: bool,
    /// Print only the tix or proposal ID
    #[arg(long)]
    ids_only: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    title: String,
    parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attach_to: Option<String>,
    expected_version: Option<i64>,
    #[serde(rename = "kind")]
    issue_kind: Option<String>,
    description: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_requirements"
    )]
    execution_requirements: Option<ExecutionRequirements>,
    priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_references: Option<Vec<String>>,
}

impl CaptureArgs {
    pub(crate) fn validate_input_mode(&self) -> Output<()> {
        if self.title == "-"
            && (self.parent.is_some()
                || self.attach.is_some()
                || self.expected_version.is_some()
                || self.kind.is_some()
                || self.description.is_some()
                || self.execution_requirements.is_some()
                || self.stdin
                || self.priority.is_some()
                || !self.secret_reference.is_empty())
        {
            return Err(input_error(
                "JSON stdin cannot be combined with finding field flags",
            ));
        }
        Ok(())
    }
}

impl Finding {
    fn read(args: &CaptureArgs) -> Output<Self> {
        let finding = if args.title == "-" {
            let bytes = read_input(Path::new("-")).map_err(input_error)?;
            serde_json::from_slice(&bytes)
                .map_err(|_| input_error("invalid finding JSON on stdin"))?
        } else {
            let description = if args.stdin {
                let bytes = read_input(Path::new("-")).map_err(input_error)?;
                Some(
                    String::from_utf8(bytes)
                        .map_err(|_| input_error("finding description must be UTF-8"))?,
                )
            } else {
                args.description.clone()
            };
            Self {
                title: args.title.clone(),
                parent: args.parent.clone(),
                attach_to: args.attach.clone(),
                expected_version: args.expected_version,
                issue_kind: args.kind.clone(),
                execution_requirements: args.execution_requirements.clone(),
                description,
                priority: args.priority,
                secret_references: (!args.secret_reference.is_empty())
                    .then(|| args.secret_reference.clone()),
            }
        };
        finding.validate()?;
        Ok(finding)
    }

    fn validate(&self) -> Output<()> {
        if self.title.trim().is_empty() {
            return Err(input_error("finding title is required"));
        }
        if self.attach_to.is_some() && self.execution_requirements.is_some() {
            return Err(input_error(
                "attachment does not take execution requirements",
            ));
        }
        if self.expected_version.is_some_and(|version| version < 1) {
            return Err(input_error("expected version must be positive"));
        }
        if self
            .issue_kind
            .as_deref()
            .is_some_and(|kind| !KINDS.contains(&kind))
        {
            return Err(input_error("unsupported finding kind"));
        }
        if self
            .description
            .as_ref()
            .is_some_and(|description| description.len() > MAX_DESCRIPTION)
        {
            return Err(input_error("finding description exceeds 16 KiB"));
        }
        for id in [&self.parent, &self.attach_to].into_iter().flatten() {
            validate_id(id).map_err(input_error)?;
        }
        Ok(())
    }
}

pub(super) fn run(client: &Client<'_>, args: CaptureArgs) -> Output<()> {
    args.validate_input_mode()?;
    let finding = Finding::read(&args)?;
    if let Some(key) = &args.idempotency_key {
        validate_id(key).map_err(input_error)?;
    }
    let binding = current::load_binding()?;
    if binding.is_none() && finding.parent.is_none() && finding.attach_to.is_none() {
        return Err(input_error(
            "add requires a turn binding, an explicit parent, or an attachment target",
        ));
    }
    let mut request = json!(finding);
    if let Some(binding) = binding {
        let principal = client
            .credentials
            .working_principal(client.project)
            .map_err(input_error)?;
        validate_execution_binding(&binding, client.origin, client.project, &principal)?;
        request["binding"] = json!({
            "ticket":binding["ticket"],"claim":binding["claim"],"generation":binding["generation"]
        });
    }
    if let Some(key) = args.idempotency_key {
        request["idempotency_key"] = json!(key);
    }
    let route = if args.dry_run {
        "/tasks/add/preview"
    } else {
        "/tasks/add"
    };
    let result = client
        .query(Request::post(route, request))
        .map_err(|error| {
            if args.dry_run && error.0 == 3 {
                failure("finding preview could not be read")
            } else {
                error
            }
        })?;
    if args.ids_only {
        let key = if !args.dry_run && result["mode"] == "suggest" {
            "proposal_id"
        } else {
            "id"
        };
        let id = result[key]
            .as_str()
            .filter(|id| validate_id(id).is_ok())
            .ok_or_else(|| failure("finding receipt has an invalid identity"))?;
        writeln!(io::stdout().lock(), "{id}").map_err(failure)
    } else {
        print_json(&result)?;
        if !args.dry_run && io::stdout().is_terminal() {
            let next = match result["mode"].as_str() {
                Some("create") if result["phase"].is_string() => {
                    result["id"].as_str().map(|id| ("accept", id))
                }
                Some("suggest") => result["proposal_id"].as_str().map(|id| ("approve", id)),
                _ => None,
            };
            if result["mode"] == "create"
                && !result["phase"].is_string()
                && let Some(id) = result["id"].as_str().filter(|id| validate_id(id).is_ok())
            {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Check tix status {id}. If acceptance is pending, use the authorized signer to run tix accept {id}."
                );
            }
            if let Some((command, id)) = next.filter(|(_, id)| validate_id(id).is_ok()) {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Next, use the authorized signer to run tix {command} {id}."
                );
            }
        }
        Ok(())
    }
}
