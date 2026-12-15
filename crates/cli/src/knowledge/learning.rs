use std::{collections::BTreeSet, env, io, path::PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use tixology::redaction::redact_credentials;
use ureq::http::StatusCode;

use super::{Connection, Display, Output, status};
use crate::{Request, failure, input_error, read_input, unknown_outcome, validate_id};

const SEQUENCE_LIMIT: u64 = 9_007_199_254_740_991;

#[derive(Subcommand)]
pub(crate) enum Learn {
    /// Create or retire the native key for one logical memory session
    Session(MemorySession),
    /// Authenticate or verify local commit notices for a logical session
    CommitOrigin(super::commit_origin::CommitOrigin),
    /// Show which learning operations the signer can use in a scope
    #[command(visible_alias = "tools")]
    Help(Help),
    /// Save evidence under a stable ID, publishing or suggesting according to the scope grants
    Record(Record),
    /// Select eligible memory IDs for the verified session without returning memory content
    Eligible(Eligibility),
    /// Reread one available memory record
    Read(Read),
    /// Confirm a record and optionally change its lifetime
    Confirm(Confirm),
    /// Mark a record as disputed
    Challenge(Change),
    /// Publish a successor with the existing scope and criticality, then retire the old record
    Replace(Replace),
    /// Retire a record
    Retire(Change),
    /// Read a signed receipt for one of your lifecycle changes
    Receipt(Receipt),
    /// Approve another author's suggestion
    Approve(Review),
    /// Reject another author's suggestion
    Reject(Review),
    /// Activate a version for a retention track (project administrator)
    ActivateVersion(ActivateVersion),
    /// Read the active version of a retention track (project administrator)
    Version(Version),
}

#[derive(Args)]
pub(crate) struct MemorySession {
    /// Delete the logical key selected by TIXOLOGY_MEMORY_SESSION
    #[arg(long)]
    retire: bool,
}

impl MemorySession {
    pub(crate) fn run(&self) -> Output<()> {
        use std::io::Write;
        if self.retire {
            crate::keystore::retire_memory_origin()
        } else {
            let capability = crate::keystore::create_memory_origin()?;
            writeln!(io::stdout().lock(), "{}", capability.as_str()).map_err(failure)
        }
    }
}

#[derive(Args)]
pub(crate) struct Help {
    #[command(flatten)]
    scope: Scope,
    /// Print the scope's permissions and allowed commands in JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(crate) struct Record {
    id: String,
    #[command(flatten)]
    draft: Draft,
    #[command(flatten)]
    scope: Scope,
    /// Save a suggestion even if the signer can publish directly
    #[arg(long, conflicts_with = "publish")]
    suggest: bool,
    /// Require direct publication
    #[arg(long)]
    publish: bool,
    #[command(flatten)]
    output: WriteDisplay,
}

#[derive(Args)]
pub(crate) struct Eligibility {
    /// Read scope, candidate IDs, or policy JSON from a file or stdin (-)
    #[arg(long = "json", value_name = "FILE", default_value = "-")]
    file: PathBuf,
}

#[derive(Args)]
pub(crate) struct Read {
    id: String,
    /// Read a suggestion instead of published memory
    #[arg(long)]
    suggestion: bool,
    #[command(flatten)]
    output: Display,
}

#[derive(Args)]
pub(crate) struct Confirm {
    /// Change memory criticality without changing its publication or new window
    #[arg(long, value_enum)]
    criticality: Option<Criticality>,
    #[command(flatten)]
    change: Change,
    #[command(flatten)]
    lifetime: Lifetime,
}

#[derive(Args)]
pub(crate) struct Replace {
    id: String,
    replacement_id: String,
    #[command(flatten)]
    draft: Draft,
    #[command(flatten)]
    sequence: Sequence,
    /// Evidence for replacing this record. Repeat to supply more references.
    #[arg(long = "change-evidence")]
    change_evidence: Vec<String>,
}

#[derive(Args)]
pub(crate) struct Change {
    id: String,
    #[command(flatten)]
    sequence: Sequence,
    /// Evidence reference. Repeat to supply more references.
    #[arg(long)]
    evidence: Vec<String>,
}

#[derive(Args)]
struct Sequence {
    /// Last observed lifecycle sequence. Use zero for a new record.
    #[arg(long, value_parser = clap::value_parser!(u64).range(0..SEQUENCE_LIMIT))]
    expected_sequence: u64,
    #[command(flatten)]
    output: WriteDisplay,
}

#[derive(Args)]
#[group(multiple = false)]
struct WriteDisplay {
    /// Print the complete signed receipt
    #[arg(long)]
    full: bool,
    /// Print the previous receipt text format
    #[arg(long)]
    legacy: bool,
    /// Print the signed receipt in JSON
    #[arg(long)]
    json: bool,
}

impl WriteDisplay {
    fn acknowledgement(&self, result: &Value, id: &str, outcome: &str) -> Output<()> {
        Display {
            full: self.full,
            legacy: self.legacy,
            json: self.json,
            ..Display::default()
        }
        .acknowledgement(result, id, outcome)
    }
}

#[derive(Args)]
pub(crate) struct Receipt {
    id: String,
    #[arg(value_parser = clap::value_parser!(u64).range(1..=SEQUENCE_LIMIT))]
    sequence: u64,
    #[command(flatten)]
    output: Display,
}

#[derive(Args)]
pub(crate) struct Review {
    id: String,
    #[command(flatten)]
    output: Display,
}

#[derive(Args)]
pub(crate) struct ActivateVersion {
    track: String,
    version: String,
    /// Required when the track already has an active version
    #[arg(long)]
    expected_version: Option<String>,
    #[command(flatten)]
    output: Display,
}

#[derive(Args)]
pub(crate) struct Version {
    track: String,
    #[command(flatten)]
    output: Display,
}

#[derive(Args)]
struct Draft {
    /// Memory text. Use --body-file to read a file or standard input.
    #[arg(required_unless_present = "body_file", conflicts_with = "body_file")]
    body: Option<String>,
    /// Read memory text from a file, or from standard input with -
    #[arg(long)]
    body_file: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "observation")]
    confidence: Confidence,
    /// Evidence reference. Repeat to supply more references.
    #[arg(long)]
    evidence: Vec<String>,
    /// Memory criticality. Records default to medium and replacements inherit.
    #[arg(long, value_enum)]
    criticality: Option<Criticality>,
    /// Mark this memory new for 1 to 86400 seconds from publication
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    new_for: Option<u64>,
    #[command(flatten)]
    lifetime: Lifetime,
}

#[derive(Clone, Copy, ValueEnum)]
enum Confidence {
    Observation,
    Hypothesis,
    Verification,
}

#[derive(Clone, Copy, ValueEnum, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Criticality {
    Critical,
    High,
    Medium,
    Low,
}

impl Draft {
    fn payload(self, scope: Value) -> Output<Value> {
        let body = if let Some(file) = self.body_file {
            String::from_utf8(read_input(&file).map_err(input_error)?).map_err(input_error)?
        } else {
            self.body
                .ok_or_else(|| input_error("supply a memory body"))?
        };
        let confidence = match self.confidence {
            Confidence::Observation => "observation",
            Confidence::Hypothesis => "hypothesis",
            Confidence::Verification => "verification",
        };
        let lifetime = self
            .lifetime
            .payload()?
            .unwrap_or_else(|| json!({"kind":"ttl","seconds":2_592_000}));
        let evidence = redact_evidence(&self.evidence);
        let mut output = json!({"body":redact_credentials(&body),"scope":scope,"confidence":confidence,
            "lifetime":lifetime,"evidence":evidence});
        if let Some(criticality) = self.criticality {
            output["criticality"] = json!(criticality);
        }
        if let Some(seconds) = self.new_for {
            output["new_for"] = json!(seconds);
        }
        Ok(output)
    }
}

#[derive(Args)]
struct Scope {
    /// Link a readable ticket. Repeat to include more tickets.
    #[arg(long)]
    ticket: Vec<String>,
    /// Link a readable phase. Repeat to include more phases.
    #[arg(long)]
    phase: Vec<String>,
    /// Use the ticket in the current turn binding
    #[arg(long)]
    current_ticket: bool,
    /// Use the nearest readable phase of the current turn's ticket
    #[arg(long)]
    current_phase: bool,
    /// Use project-wide task grants in a bound session
    #[arg(long, conflicts_with_all = ["ticket", "phase", "current_ticket", "current_phase"])]
    project_wide: bool,
    #[arg(long)]
    related_project: Vec<String>,
    #[arg(long)]
    capability: Vec<String>,
    #[arg(long)]
    component: Vec<String>,
    #[arg(long)]
    file: Vec<String>,
    /// Link a symbol as FILE:NAME. Repeat to include more symbols.
    #[arg(long)]
    symbol: Vec<String>,
    #[arg(long)]
    test: Vec<String>,
    #[arg(long)]
    platform: Vec<String>,
    #[arg(long)]
    version: Vec<String>,
}

impl Scope {
    fn payload(mut self, client: &Connection<'_>) -> Output<Value> {
        if self.current_ticket
            || (!self.project_wide
                && self.ticket.is_empty()
                && self.phase.is_empty()
                && !self.current_phase
                && env::var_os("TIXOLOGY_TURN_BINDING").is_some())
        {
            self.ticket.push(client.bound_scope(false)?);
        }
        if self.current_phase {
            self.phase.push(client.bound_scope(true)?);
        }
        let mut result = Map::from_iter([("project".to_owned(), json!(client.project))]);
        for (field, values) in [
            ("tickets", self.ticket),
            ("phases", self.phase),
            ("projects", self.related_project),
            ("capabilities", self.capability),
            ("components", self.component),
            ("files", self.file),
            ("tests", self.test),
            ("platforms", self.platform),
            ("versions", self.version),
        ] {
            if !values.is_empty() {
                result.insert(
                    field.into(),
                    json!(values.into_iter().collect::<BTreeSet<_>>()),
                );
            }
        }
        if !self.symbol.is_empty() {
            let symbols = self
                .symbol
                .iter()
                .map(|value| split(value, "--symbol FILE:NAME"))
                .collect::<Output<BTreeSet<_>>>()?;
            result.insert(
                "symbols".into(),
                json!(
                    symbols
                        .into_iter()
                        .map(|(file, name)| json!({"file":file,"name":name}))
                        .collect::<Vec<_>>()
                ),
            );
        }
        Ok(Value::Object(result))
    }
}

#[derive(Args)]
#[group(multiple = false)]
struct Lifetime {
    /// Expire after this many seconds (default 2592000)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=31_536_000))]
    ttl: Option<u32>,
    /// Expire at this Unix second
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=SEQUENCE_LIMIT))]
    expires_at: Option<u64>,
    #[arg(long)]
    until_ticket: Option<String>,
    #[arg(long)]
    until_phase: Option<String>,
    /// Expire when this TICKET:GENERATION ends
    #[arg(long)]
    until_session: Option<String>,
    /// Expire when this TICKET:ENROLLMENT ends
    #[arg(long)]
    until_run: Option<String>,
    /// Expire when this TRACK:VERSION changes
    #[arg(long)]
    until_version: Option<String>,
    /// Expire when this TICKET:REVISION changes
    #[arg(long)]
    until_revision: Option<String>,
    /// Keep the record until retirement or replacement (project administrator)
    #[arg(long)]
    permanent: bool,
}

impl Lifetime {
    fn payload(self) -> Output<Option<Value>> {
        let value = if let Some(seconds) = self.ttl {
            json!({"kind":"ttl","seconds":seconds})
        } else if let Some(expires_at) = self.expires_at {
            json!({"kind":"absolute","expires_at":expires_at})
        } else if let Some(ticket) = self.until_ticket {
            json!({"kind":"ticket","ticket":ticket})
        } else if let Some(phase) = self.until_phase {
            json!({"kind":"phase","phase":phase})
        } else if let Some(value) = self.until_session {
            let (ticket, generation) = split(&value, "--until-session TICKET:GENERATION")?;
            json!({"kind":"session","ticket":ticket,"generation":generation})
        } else if let Some(value) = self.until_run {
            let (ticket, enrollment) = split(&value, "--until-run TICKET:ENROLLMENT")?;
            json!({"kind":"workflow_run","ticket":ticket,"enrollment":enrollment})
        } else if let Some(value) = self.until_version {
            let (track, version) = split(&value, "--until-version TRACK:VERSION")?;
            json!({"kind":"version","track":track,"version":version})
        } else if let Some(value) = self.until_revision {
            let (ticket, revision) = split(&value, "--until-revision TICKET:REVISION")?;
            let revision = revision
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=SEQUENCE_LIMIT).contains(n))
                .ok_or_else(|| input_error("invalid ticket revision"))?;
            json!({"kind":"revision","ticket":ticket,"revision":revision})
        } else if self.permanent {
            json!({"kind":"permanent"})
        } else {
            return Ok(None);
        };
        Ok(Some(value))
    }
}

fn split<'a>(value: &'a str, usage: &str) -> Output<(&'a str, &'a str)> {
    value
        .split_once(':')
        .filter(|(left, right)| !left.is_empty() && !right.is_empty())
        .ok_or_else(|| input_error(format!("use {usage}")))
}

fn record_route(id: &str, suggestion: bool) -> Output<String> {
    validate_id(id).map_err(input_error)?;
    Ok(if suggestion {
        format!("/memory/{id}/suggest")
    } else {
        format!("/memory/{id}")
    })
}

impl Connection<'_> {
    pub(crate) fn learn(&self, command: Learn) -> Output<()> {
        match &command {
            Learn::Read(args) => args.output.validate()?,
            Learn::Receipt(args) => args.output.validate()?,
            Learn::Version(args) => args.output.validate()?,
            Learn::Approve(args) | Learn::Reject(args) => args.output.validate()?,
            Learn::ActivateVersion(args) => args.output.validate()?,
            _ => {}
        }
        match command {
            Learn::Session(args) => args.run(),
            Learn::CommitOrigin(args) => args.run(),
            Learn::Help(args) => self.learn_help(args),
            Learn::Record(args) => self.record(args),
            Learn::Eligible(args) => self.eligible(args),
            Learn::Read(args) => args
                .output
                .record(&self.get(record_route(&args.id, args.suggestion)?)?),
            Learn::Confirm(args) => self.change(
                args.change,
                "confirm",
                args.lifetime.payload()?,
                args.criticality,
            ),
            Learn::Challenge(args) => self.change(args, "challenge", None, None),
            Learn::Retire(args) => self.change(args, "retire", None, None),
            Learn::Replace(args) => self.replace(args),
            Learn::Receipt(args) => args
                .output
                .record(&self.get(receipt_route(&args.id, args.sequence)?)?),
            Learn::Approve(args) => self.review(args, "approve", "published"),
            Learn::Reject(args) => self.review(args, "reject", "rejected"),
            Learn::ActivateVersion(args) => self.activate_version(args),
            Learn::Version(args) => {
                validate_id(&args.track).map_err(input_error)?;
                args.output
                    .record(&self.get(format!("/memory-versions/{}", args.track))?)
            }
        }
    }

    fn bound_scope(&self, phase: bool) -> Output<String> {
        let binding = self.current_binding(phase, "--ticket ID, --phase ID, or --project-wide")?;
        let current = self.exchange(Request::post("/knowledge/current", binding), false)?;
        current["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| failure("current scope unavailable"))
    }

    fn permissions(&self, scope: Value) -> Output<Value> {
        self.exchange(Request::post("/memory-permissions", scope), false)
    }

    fn learn_help(&self, args: Help) -> Output<()> {
        let scope = args.scope.payload(self)?;
        let permissions = self.permissions(scope.clone())?;
        let mut commands = vec![
            "tix search QUERY".to_owned(),
            "tix learn read ID".to_owned(),
            "tix learn eligible --json FILE".to_owned(),
        ];
        let mut anchors = Vec::new();
        for (flag, key) in [("--ticket", "tickets"), ("--phase", "phases")] {
            for value in scope[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let selector = format!("{flag} {value}");
                commands.push(format!("tix knowledge {selector}"));
                anchors.push(selector);
            }
        }
        let anchor_flags = if anchors.is_empty() {
            "--project-wide".to_owned()
        } else {
            anchors.join(" ")
        };
        if permissions["write"] == true {
            commands.push(format!("tix learn record ID TEXT --publish {anchor_flags}"));
            commands.push(format!("tix learn record ID TEXT --publish --criticality critical --new-for 3600 {anchor_flags}"));
            commands.extend(
                [
                    "tix learn confirm ID --expected-sequence N",
                    "tix learn confirm ID --expected-sequence N --criticality high",
                    "tix learn challenge ID --expected-sequence N",
                    "tix learn replace ID SUCCESSOR TEXT --expected-sequence N",
                    "tix learn replace ID SUCCESSOR TEXT --expected-sequence N --criticality low --new-for 3600",
                    "tix learn retire ID --expected-sequence N",
                    "tix learn receipt ID SEQUENCE",
                ]
                .map(str::to_owned),
            );
        }
        if permissions["suggest"] == true {
            commands.push(format!("tix learn record ID TEXT --suggest {anchor_flags}"));
        }
        if permissions["suggest"] == true || permissions["approve"] == true {
            commands.push("tix learn read ID --suggestion".into());
        }
        if permissions["approve"] == true {
            commands.extend(["tix learn approve ID", "tix learn reject ID"].map(str::to_owned));
        }
        if permissions["administrator"] == true {
            commands.extend(
                [
                    "tix learn activate-version TRACK VERSION",
                    "tix learn version TRACK",
                ]
                .map(str::to_owned),
            );
        }
        if args.json {
            super::render::json(
                &mut io::stdout().lock(),
                &json!({"scope":scope,"permissions":permissions,"commands":commands}),
            )
        } else {
            use std::io::Write;
            writeln!(io::stdout().lock(), "{}", commands.join("\n")).map_err(failure)
        }
    }

    pub(crate) fn memory_session_request(
        &self,
        route: &str,
        mut body: Value,
    ) -> Output<(Request, Option<String>)> {
        let mut session = None;
        if env::var_os("TIXOLOGY_MEMORY_SESSION").is_some()
            && let Some((proof, handle)) = crate::keystore::memory_origin_proof(
                self.project,
                route,
                &self.principal()?,
                &body,
            )?
        {
            body["origin_proof"] = json!(proof);
            session = Some(handle);
        }
        Ok((Request::post(route, body), session))
    }

    fn eligible(&self, args: Eligibility) -> Output<()> {
        let body: Value = serde_json::from_slice(&read_input(&args.file).map_err(input_error)?)
            .map_err(|_| input_error("invalid memory eligibility JSON"))?;
        if !body.is_object() || body.get("origin_proof").is_some() {
            return Err(input_error(
                "supply eligibility options without an origin proof",
            ));
        }
        let (request, session) = self.memory_session_request("/memory-eligibility", body)?;
        if session.is_none() {
            return Err(input_error(
                "memory eligibility requires TIXOLOGY_MEMORY_SESSION",
            ));
        }
        let response = self.exchange(request, false)?;
        super::render::json(&mut io::stdout().lock(), &response)
    }

    fn record(&self, args: Record) -> Output<()> {
        validate_id(&args.id).map_err(input_error)?;
        let scope = args.scope.payload(self)?;
        let body = args.draft.payload(scope.clone())?;
        let suggestion = if args.suggest || args.publish {
            args.suggest
        } else {
            let permissions = self.permissions(scope)?;
            if permissions["write"] == true {
                false
            } else if permissions["suggest"] == true {
                true
            } else {
                return Err(failure(
                    "scope grants permit neither memory publication nor suggestion",
                ));
            }
        };
        let route = record_route(&args.id, suggestion)?;
        let (request, session) = self.memory_session_request(&route, body.clone())?;
        let result = match self.exchange(request, true) {
            Err(error) if error.0 == 3 || status(&error, StatusCode::CONFLICT) => {
                let actor = self.principal()?;
                match self.get(&route) {
                    Ok(record)
                        if same_record(&record, &args.id, &body, &actor)
                            && session
                                .as_deref()
                                .is_none_or(|handle| record["origin_session"] == handle)
                            && (suggestion
                                || (record["disposition"] == "published"
                                    && record.get("review").is_none())) =>
                    {
                        record
                    }
                    _ if error.0 == 3 => {
                        return Err(unknown_outcome(format!(
                            "could not verify memory {}; check tix learn read {}{} before retrying the same ID",
                            args.id,
                            args.id,
                            if suggestion { " --suggestion" } else { "" }
                        )));
                    }
                    _ => return Err(error),
                }
            }
            other => other?,
        };
        args.output.acknowledgement(&result, &args.id, "recorded")
    }

    fn change(
        &self,
        args: Change,
        action: &str,
        lifetime: Option<Value>,
        criticality: Option<Criticality>,
    ) -> Output<()> {
        let mut body = json!({"expected_sequence":args.sequence.expected_sequence,
            "evidence":redact_evidence(&args.evidence)});
        if let Some(lifetime) = lifetime {
            body["lifetime"] = lifetime;
        }
        if let Some(criticality) = criticality {
            body["criticality"] = json!(criticality);
        }
        self.change_request(&args.id, action, body, args.sequence)
    }

    fn replace(&self, args: Replace) -> Output<()> {
        validate_id(&args.replacement_id).map_err(input_error)?;
        let current = self.get(record_route(&args.id, false)?)?;
        let mut replacement = args.draft.payload(current["scope"].clone())?;
        if replacement.get("criticality").is_none()
            && let Some(criticality) = current.get("criticality")
        {
            replacement["criticality"] = criticality.clone();
        }
        let body = json!({"expected_sequence":args.sequence.expected_sequence,"evidence":redact_evidence(&args.change_evidence),
            "replacement_id":args.replacement_id,"replacement":replacement});
        self.change_request(&args.id, "replace", body, args.sequence)
    }

    fn change_request(&self, id: &str, action: &str, body: Value, args: Sequence) -> Output<()> {
        let route = format!("{}/{action}", record_route(id, false)?);
        let (request, session) = self.memory_session_request(&route, body.clone())?;
        let result = match self.exchange(request, true) {
            Err(error) if error.0 == 3 => {
                let sequence = args.expected_sequence + 1;
                self.recover_change(id, action, sequence, &body, session.as_deref()).ok_or_else(|| {
                    unknown_outcome(format!("check tix learn receipt {id} {sequence} and compare the change before retrying"))
                })?
            }
            other => other?,
        };
        args.output.acknowledgement(&result, id, action)
    }

    fn recover_change(
        &self,
        id: &str,
        action: &str,
        sequence: u64,
        draft: &Value,
        session: Option<&str>,
    ) -> Option<Value> {
        // A confirmation receipt stores the resulting lifetime. It cannot
        // distinguish keeping a lifetime from renewing it with the same policy.
        if action == "confirm" {
            return None;
        }
        let actor = self.principal().ok()?;
        let receipt = self.get(receipt_route(id, sequence).ok()?).ok()?;
        if receipt["id"] != id
            || receipt["sequence"] != sequence
            || receipt["actor"] != actor
            || receipt["action"] != action
            || receipt["evidence"] != draft["evidence"]
            || session.is_some_and(|handle| receipt["origin_session"] != handle)
        {
            return None;
        }
        if action == "replace" {
            let successor = draft["replacement_id"].as_str()?;
            let record = self.get(record_route(successor, false).ok()?).ok()?;
            if receipt["replacement_id"] != successor
                || !same_record(&record, successor, &draft["replacement"], &actor)
            {
                return None;
            }
        }
        Some(receipt)
    }

    fn review(&self, args: Review, action: &str, disposition: &str) -> Output<()> {
        let route = record_route(&args.id, true)?;
        let (request, session) =
            self.memory_session_request(&format!("{route}/{action}"), json!({}))?;
        let result = match self.exchange(request, true) {
            Err(error) if error.0 == 3 || status(&error, StatusCode::CONFLICT) => {
                let actor = self.principal()?;
                match self.get(&route) {
                    Ok(record)
                        if record["id"] == args.id
                            && record["disposition"] == disposition
                            && record["review"]["actor"] == actor
                            && session.as_deref().is_none_or(|handle| {
                                record["review"]["origin_session"] == handle
                            }) =>
                    {
                        record
                    }
                    _ if error.0 == 3 => {
                        return Err(unknown_outcome(format!(
                            "check tix learn read {} --suggestion before retrying the review",
                            args.id
                        )));
                    }
                    _ => return Err(error),
                }
            }
            other => other?,
        };
        args.output.acknowledgement(&result, &args.id, disposition)
    }

    fn activate_version(&self, args: ActivateVersion) -> Output<()> {
        validate_id(&args.track).map_err(input_error)?;
        let route = format!("/memory-versions/{}", args.track);
        let body = json!({"version":args.version,"expected_version":args.expected_version});
        let result = match self.exchange(Request::post(route, body), true) {
            Err(error) if error.0 == 3 => {
                return Err(unknown_outcome(format!(
                    "check tix learn version {} before retrying activation",
                    args.track
                )));
            }
            other => other?,
        };
        args.output
            .acknowledgement(&result, &args.track, "activated")
    }
}

fn receipt_route(id: &str, sequence: u64) -> Output<String> {
    Ok(format!("{}/receipt/{sequence}", record_route(id, false)?))
}

fn redact_evidence(evidence: &[String]) -> Vec<String> {
    evidence
        .iter()
        .map(|item| redact_credentials(item))
        .collect()
}

fn same_record(record: &Value, id: &str, draft: &Value, actor: &str) -> bool {
    record["id"] == id
        && record["author"] == actor
        && record["criticality"].as_str().unwrap_or("medium")
            == draft["criticality"].as_str().unwrap_or("medium")
        && record["new_for"] == draft["new_for"]
        && ["scope", "body", "confidence", "lifetime", "evidence"]
            .into_iter()
            .all(|key| record.get(key) == draft.get(key))
}

#[cfg(test)]
mod criticality_tests {
    use clap::Parser;

    #[test]
    fn replacement_accepts_explicit_criticality_and_new_window() {
        assert!(
            crate::Options::try_parse_from([
                "tix",
                "learn",
                "replace",
                "old",
                "successor",
                "Updated",
                "--expected-sequence",
                "0",
                "--criticality",
                "low",
                "--new-for",
                "3600",
            ])
            .is_ok()
        );
    }

    #[test]
    fn accepts_memory_criticality_new_window_and_session_commands() {
        for criticality in ["critical", "high", "medium", "low"] {
            assert!(
                crate::Options::try_parse_from([
                    "tix",
                    "learn",
                    "record",
                    "memo",
                    "Test",
                    "--criticality",
                    criticality,
                    "--new-for",
                    "3600",
                    "--project-wide",
                ])
                .is_ok()
            );
        }
        assert!(
            crate::Options::try_parse_from([
                "tix",
                "learn",
                "confirm",
                "memo",
                "--criticality",
                "low",
                "--expected-sequence",
                "1",
            ])
            .is_ok()
        );
        assert!(crate::Options::try_parse_from(["tix", "learn", "session"]).is_ok());
        assert!(
            crate::Options::try_parse_from([
                "tix",
                "learn",
                "record",
                "memo",
                "Test",
                "--new-for",
                "86401",
                "--project-wide",
            ])
            .is_err()
        );
    }
}

#[cfg(test)]
mod eligibility_command_tests {
    use clap::Parser;

    #[test]
    fn eligibility_accepts_a_local_json_input_and_defaults_to_stdin() {
        assert!(crate::Options::try_parse_from(["tix", "learn", "eligible"]).is_ok());
        assert!(
            crate::Options::try_parse_from(["tix", "learn", "eligible", "--json", "-"]).is_ok()
        );
    }
}
