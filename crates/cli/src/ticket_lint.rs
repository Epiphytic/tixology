use std::{collections::BTreeMap, io::Write, path::PathBuf};

use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{CliError, failure, input_error, knowledge::Connection, read_json, validate_id};

#[derive(Args)]
pub(crate) struct Lint {
    /// Check one ticket by native ID, including a completed ticket
    #[arg(conflicts_with = "phase")]
    ticket: Option<String>,
    /// Check members of this native phase
    #[arg(long)]
    phase: Option<String>,
    /// Include completed tickets in a phase or project scan
    #[arg(long, conflicts_with = "ticket")]
    include_completed: bool,
    /// Check draft tickets against the same rules
    #[arg(long)]
    include_drafts: bool,
    /// Read project rule overrides from this JSON file
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct Template {
    /// Ticket type
    #[arg(value_enum)]
    kind: Kind,
    /// Read project rule overrides from this JSON file
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Bug,
    Feature,
    Task,
    Epic,
    Chore,
    Investigation,
    Decision,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Format {
    Text,
    TextOrItems,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    field: String,
    format: Format,
    fix: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectRules {
    project: String,
    types: BTreeMap<Kind, Vec<Rule>>,
}

#[derive(Serialize)]
struct Finding {
    ticket: String,
    #[serde(rename = "type")]
    kind: Option<Kind>,
    field: String,
    code: &'static str,
    fix: String,
}

#[derive(Default, Serialize)]
struct Report {
    checked: usize,
    drafts_skipped: usize,
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    duplicates: BTreeMap<String, Value>,
}

fn built_in_rules() -> BTreeMap<Kind, Vec<Rule>> {
    use Format::{Text, TextOrItems};
    [
        (
            Kind::Bug,
            vec![
                (
                    "actual_behavior",
                    Text,
                    "Describe the behavior you observed.",
                ),
                (
                    "expected_behavior",
                    Text,
                    "Describe the behavior you expected.",
                ),
                (
                    "reproduction",
                    TextOrItems,
                    "Add steps that reproduce the bug.",
                ),
            ],
        ),
        (
            Kind::Feature,
            vec![(
                "acceptance_criteria",
                TextOrItems,
                "Add observable acceptance criteria for the feature.",
            )],
        ),
        (
            Kind::Epic,
            vec![(
                "success_criteria",
                TextOrItems,
                "Add observable success criteria for the epic.",
            )],
        ),
        (
            Kind::Decision,
            vec![("rationale", Text, "Explain why you made the decision.")],
        ),
    ]
    .into_iter()
    .map(|(kind, fields)| {
        let rules = fields
            .into_iter()
            .map(|(field, format, fix)| Rule {
                field: field.into(),
                format,
                fix: fix.into(),
            })
            .collect();
        (kind, rules)
    })
    .collect()
}

fn rules(
    path: Option<&std::path::Path>,
    project: Option<&str>,
) -> Result<BTreeMap<Kind, Vec<Rule>>, CliError> {
    let mut rules = built_in_rules();
    if let Some(path) = path {
        let bytes = read_json(path).map_err(input_error)?;
        let mut config: ProjectRules = serde_json::from_slice(&bytes).map_err(input_error)?;
        validate_id(&config.project).map_err(input_error)?;
        if project.is_some_and(|project| project != config.project) {
            return Err(input_error("lint rules do not match the selected project"));
        }
        for configured in config.types.values_mut() {
            configured.sort_unstable_by(|a, b| a.field.cmp(&b.field));
            for rule in configured.iter() {
                if rule.field.is_empty()
                    || rule.field.len() > 64
                    || !rule.field.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    })
                    || matches!(
                        rule.field.as_str(),
                        "draft" | "issue_type" | "ticket_schema_version"
                    )
                    || rule.fix.trim().is_empty()
                {
                    return Err(input_error(format!(
                        "invalid lint rule for {:?}",
                        rule.field
                    )));
                }
            }
            if let Some(duplicate) = configured
                .windows(2)
                .find(|pair| pair[0].field == pair[1].field)
            {
                return Err(input_error(format!(
                    "duplicate lint rule for {:?}",
                    duplicate[0].field
                )));
            }
        }
        rules.extend(config.types);
    }
    Ok(rules)
}

pub(crate) fn template(args: &Template, project: Option<&str>) -> Result<(), CliError> {
    let rules = rules(args.rules.as_deref(), project)?;
    let mut document = Map::from_iter([
        ("ticket_schema_version".to_owned(), json!(1)),
        ("issue_type".to_owned(), json!(args.kind)),
        ("draft".to_owned(), json!(true)),
    ]);
    for rule in rules.get(&args.kind).into_iter().flatten() {
        let placeholder = match rule.format {
            Format::Text => json!(""),
            Format::TextOrItems => json!([]),
        };
        document.insert(rule.field.clone(), placeholder);
    }
    writeln!(std::io::stdout().lock(), "{}", Value::Object(document)).map_err(failure)
}

fn problem(value: Option<&Value>, format: Format) -> Option<&'static str> {
    match value {
        None => Some("missing"),
        Some(Value::String(text)) => text.trim().is_empty().then_some("empty"),
        Some(Value::Array(items)) if matches!(format, Format::TextOrItems) => {
            if items.iter().any(|item| !item.is_string()) {
                Some("malformed")
            } else if items.is_empty()
                || items
                    .iter()
                    .any(|item| item.as_str().is_some_and(|text| text.trim().is_empty()))
            {
                Some("empty")
            } else {
                None
            }
        }
        Some(_) => Some("malformed"),
    }
}

impl Report {
    fn inspect(
        &mut self,
        ticket: &str,
        node: &Value,
        rules: &BTreeMap<Kind, Vec<Rule>>,
        include_drafts: bool,
    ) -> Result<(), CliError> {
        if node["id"].as_str() != Some(ticket)
            || !node["path"]
                .as_str()
                .is_some_and(|path| path.starts_with("/task/"))
            || node.get("document").is_none()
        {
            return Err(failure(format!("{ticket} is not a readable ticket")));
        }
        let document = &node["document"];
        if document["draft"].as_bool() == Some(true) && !include_drafts {
            self.drafts_skipped += 1;
            return Ok(());
        }
        self.checked += 1;
        if !document.is_object()
            || document
                .get("ticket_schema_version")
                .is_some_and(|version| version.as_u64() != Some(1))
        {
            return Ok(());
        }
        let Some(kind) = document.get("issue_type") else {
            return Ok(());
        };
        let Ok(kind) = Kind::deserialize(kind) else {
            self.findings.push(Finding {
                ticket: ticket.into(),
                kind: None,
                field: "issue_type".into(),
                code: "malformed",
                fix: "Set the issue type to bug, feature, task, epic, chore, investigation, or decision.".into(),
            });
            return Ok(());
        };
        for rule in rules.get(&kind).into_iter().flatten() {
            if let Some(code) = problem(document.get(&rule.field), rule.format) {
                self.findings.push(Finding {
                    ticket: ticket.into(),
                    kind: Some(kind),
                    field: rule.field.clone(),
                    code,
                    fix: rule.fix.clone(),
                });
            }
        }
        Ok(())
    }
}

pub(crate) fn run(connection: &Connection<'_>, project: &str, args: Lint) -> Result<(), CliError> {
    let rules = rules(args.rules.as_deref(), Some(project))?;
    let mut report = Report::default();
    let mut inspect = |ticket: &str| {
        validate_id(ticket).map_err(input_error)?;
        let node = connection.get(format!("/nodes/{ticket}?duplicates=1"))?;
        let previous = report.checked;
        report.inspect(ticket, &node, &rules, args.include_drafts)?;
        if report.checked > previous
            && let Some(candidates) = node.get("duplicates")
            && (candidates["truncated"] == true
                || candidates["matches"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty()))
        {
            report
                .duplicates
                .insert(ticket.to_owned(), candidates.clone());
        }
        Ok(())
    };
    if let Some(ticket) = args.ticket {
        inspect(&ticket)?;
    } else {
        if let Some(phase) = &args.phase {
            validate_id(phase).map_err(input_error)?;
            connection.get(format!("/phases/{phase}"))?;
        }
        let completion = if args.include_completed {
            "all"
        } else {
            "unfinished"
        };
        let mut cursor = None;
        loop {
            let page = connection.ticket_list_page(json!({
                "phase": args.phase, "completion": completion, "limit": 100, "cursor": cursor,
            }))?;
            let items = page["items"]
                .as_array()
                .ok_or_else(|| failure("invalid ticket list"))?;
            for item in items {
                let id = item["id"]
                    .as_str()
                    .ok_or_else(|| failure("invalid ticket list ID"))?;
                inspect(id)?;
            }
            match page.get("next_cursor") {
                Some(Value::Null) => break,
                Some(Value::String(next))
                    if !items.is_empty() && cursor.as_deref() != Some(next.as_str()) =>
                {
                    cursor = Some(next.clone());
                }
                _ => return Err(failure("invalid ticket list cursor")),
            }
        }
    }
    report
        .findings
        .sort_unstable_by(|a, b| (&a.ticket, &a.field).cmp(&(&b.ticket, &b.field)));
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, &report).map_err(failure)?;
    writeln!(stdout).map_err(failure)?;
    if report.findings.is_empty() {
        Ok(())
    } else {
        Err((4, "ticket lint found issues".into()))
    }
}
