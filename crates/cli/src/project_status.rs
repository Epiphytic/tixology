use std::{
    io::{self, Read, Write},
    process::{Command, Stdio},
    time::Instant,
};

use clap::Args as ClapArgs;
use serde_json::{Value, json};
use tixology_identity::client::canonical_origin;

use crate::{CliError, Credentials, Method, Request, failure, http_exchange, input_error};

type Result<T> = std::result::Result<T, CliError>;

#[derive(ClapArgs)]
pub(super) struct Args {
    /// Canonical task branch scope (defaults to /task/)
    #[arg(long, default_value = "/task/")]
    scope: String,
    /// Show detailed status for one registered phase or task subtree ID
    #[arg(long, conflicts_with = "task")]
    phase: Option<String>,
    /// Show detailed status for one exact task ID
    #[arg(long, conflicts_with = "phase")]
    task: Option<String>,
    /// Maximum open tasks to request (1 to 100)
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u8).range(1..=100))]
    limit: u8,
    /// Emit raw JSON response from the signed dashboard status endpoint
    #[arg(long)]
    json: bool,
    /// Print only the interactive dashboard deep-link URL without querying the server
    #[arg(long)]
    url: bool,
    /// Open the interactive dashboard URL in the system browser
    #[arg(long)]
    open: bool,
}

impl Args {
    pub(super) fn is_url_only(&self) -> bool {
        self.url
    }

    pub(super) fn dashboard_url(&self, origin: &str) -> Result<String> {
        let (origin, _) = canonical_origin(origin).map_err(input_error)?;
        let base = format!("{origin}/dashboard/");
        if let Some(id) = &self.task {
            tixology::validate_id(id).map_err(input_error)?;
            return Ok(format!("{base}#view=task&id={id}"));
        }
        if let Some(phase) = &self.phase {
            tixology::validate_id(phase).map_err(input_error)?;
            return Ok(format!("{base}#view=phase&id={phase}"));
        }
        Ok(base)
    }

    pub(super) fn print_url(&self, origin: &str) -> Result<()> {
        let url = self.dashboard_url(origin)?;
        if self.open {
            open_browser(&url)?;
        }
        writeln!(io::stdout().lock(), "{url}").map_err(failure)
    }

    pub(super) fn run(&self, origin: &str, project: &str, credentials: &Credentials) -> Result<()> {
        let (origin, _) = canonical_origin(origin).map_err(input_error)?;
        tixology::validate_id(project).map_err(input_error)?;
        if !self.scope.starts_with("/task/") || tixology::validate_path(&self.scope).is_err() {
            return Err(input_error("expected a canonical /task/ branch scope"));
        }
        let (route, body) = if let Some(id) = &self.task {
            tixology::validate_id(id).map_err(input_error)?;
            ("/dashboard/task", json!({"scope": self.scope, "id": id}))
        } else if let Some(phase) = &self.phase {
            tixology::validate_id(phase).map_err(input_error)?;
            (
                "/dashboard/phase",
                json!({"scope": self.scope, "phase": phase, "limit": self.limit}),
            )
        } else {
            (
                "/dashboard/status",
                json!({"scope": self.scope, "limit": self.limit}),
            )
        };
        let payload = serde_json::to_vec(&body).map_err(failure)?;
        let request = Request::new(Method::POST, route, Some(payload));
        let url = request.url(origin, project).map_err(input_error)?;
        let mut reply = http_exchange(
            &request,
            &url,
            credentials,
            Some(Instant::now() + std::time::Duration::from_secs(10)),
            false,
        )
        .map_err(|_| failure("project status request failed"))?;
        let status = reply.status();
        let mut bytes = Vec::new();
        reply
            .body_mut()
            .as_reader()
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(failure)?;
        if !status.is_success() {
            return Err(failure(format!(
                "project status read returned HTTP {}",
                status.as_u16()
            )));
        }
        if bytes.len() > 64 * 1024 {
            return Err(failure("project status response exceeded 64 KiB limit"));
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(failure)?;
        let dash_url = self.dashboard_url(origin)?;
        if self.open {
            open_browser(&dash_url)?;
        }
        let mut out = io::stdout().lock();
        if self.json {
            serde_json::to_writer(&mut out, &value).map_err(failure)?;
            writeln!(out).map_err(failure)?;
            return Ok(());
        }
        if self.task.is_some() {
            render_task(&mut out, &value, &dash_url)
        } else if self.phase.is_some() {
            render_phase(&mut out, &value, &dash_url)
        } else {
            render_overview(&mut out, &value, &dash_url)
        }
    }
}

fn is_in_process(status: &str) -> bool {
    matches!(
        status,
        "claimed" | "awaiting-review" | "reviewing" | "accepted"
    )
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let minutes = secs / 60;
    if minutes < 60 {
        return format!("{minutes}m");
    }
    let hours = minutes / 60;
    let rem_minutes = minutes % 60;
    if hours < 24 {
        return if rem_minutes == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem_minutes}m")
        };
    }
    let days = hours / 24;
    let rem_hours = hours % 24;
    if rem_hours == 0 {
        format!("{days}d")
    } else {
        format!("{days}d {rem_hours}h")
    }
}

fn format_iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn sanitize(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn elapsed_label(observed_at: i64, start: Option<i64>) -> String {
    match start {
        Some(ts) => format_duration(observed_at.saturating_sub(ts).max(0) as u64),
        None => "unknown".to_owned(),
    }
}

fn render_item_line(out: &mut impl Write, observed_at: i64, item: &Value) -> Result<()> {
    let status = item["status"].as_str().unwrap_or("unknown");
    let id = item["id"].as_str().unwrap_or("?");
    let title = sanitize(item["title"].as_str().unwrap_or(id));
    let priority = item["priority"].as_i64().unwrap_or(100);
    let phase = item["phase_id"].as_str().unwrap_or("-");
    let dwell = elapsed_label(observed_at, item["state_since"].as_i64());
    let age = elapsed_label(observed_at, item["created_at"].as_i64());
    let since_iso = item["state_since"]
        .as_i64()
        .map(format_iso_utc)
        .unwrap_or_else(|| "unknown".to_owned());
    writeln!(
        out,
        "  [P{priority}] [{status}] {id} ({phase}) — {title} | dwell {dwell} | age {age} | since {since_iso}"
    )
    .map_err(failure)
}

fn render_overview(out: &mut impl Write, value: &Value, dash_url: &str) -> Result<()> {
    let observed_at = value["observed_at"].as_i64().unwrap_or(0);
    let empty = Vec::new();
    let items = value["items"].as_array().unwrap_or(&empty);
    let mut in_process = Vec::new();
    let mut queued = Vec::new();
    for item in items {
        if is_in_process(item["status"].as_str().unwrap_or("")) {
            in_process.push(item);
        } else {
            queued.push(item);
        }
    }
    let project = value["project"].as_str().unwrap_or("project");
    let scope = value["scope"].as_str().unwrap_or("/task/");
    writeln!(
        out,
        "Project status: {project} ({scope}) observed {}",
        format_iso_utc(observed_at)
    )
    .map_err(failure)?;
    writeln!(out, "Dashboard: {dash_url}").map_err(failure)?;
    let in_process_total = value["counts"]["in_process"]
        .as_u64()
        .unwrap_or(in_process.len() as u64);
    let queued_total = value["counts"]["queued"]
        .as_u64()
        .unwrap_or(queued.len() as u64);
    writeln!(out, "In Process ({in_process_total}):").map_err(failure)?;
    if in_process.is_empty() {
        writeln!(out, "  (none)").map_err(failure)?;
    } else {
        for item in in_process {
            render_item_line(out, observed_at, item)?;
        }
    }
    writeln!(out, "Queued ({queued_total}):").map_err(failure)?;
    if queued.is_empty() {
        writeln!(out, "  (none)").map_err(failure)?;
    } else {
        for item in queued {
            render_item_line(out, observed_at, item)?;
        }
    }
    if value["has_more"] == true {
        writeln!(
            out,
            "(showing subset of {} open tasks)",
            value["total"].as_u64().unwrap_or(0)
        )
        .map_err(failure)?;
    }
    Ok(())
}

fn render_task(out: &mut impl Write, value: &Value, dash_url: &str) -> Result<()> {
    let observed_at = value["observed_at"].as_i64().unwrap_or(0);
    let task = &value["task"];
    writeln!(out, "Task detail: {}", dash_url).map_err(failure)?;
    render_item_line(out, observed_at, task)?;
    if let Some(owner) = task["owner"].as_str() {
        writeln!(out, "  Owner: {}", sanitize(owner)).map_err(failure)?;
    }
    if let Some(reason) = task["reason"].as_str() {
        writeln!(out, "  Reason: {}", sanitize(reason)).map_err(failure)?;
    }
    if let Some(desc) = task["description"].as_str() {
        writeln!(out, "  Description: {}", sanitize(desc)).map_err(failure)?;
    }
    Ok(())
}

fn render_phase(out: &mut impl Write, value: &Value, dash_url: &str) -> Result<()> {
    let observed_at = value["observed_at"].as_i64().unwrap_or(0);
    let phase_id = value["phase"]["id"].as_str().unwrap_or("?");
    let total = value["counts"]["total"].as_u64().unwrap_or(0);
    let completed = value["counts"]["completed"].as_u64().unwrap_or(0);
    let in_process = value["counts"]["in_process"].as_u64().unwrap_or(0);
    let queued = value["counts"]["queued"].as_u64().unwrap_or(0);
    writeln!(
        out,
        "Phase {phase_id}: {completed}/{total} completed, {in_process} in process, {queued} queued"
    )
    .map_err(failure)?;
    writeln!(out, "Dashboard: {dash_url}").map_err(failure)?;
    for item in value["items"].as_array().into_iter().flatten() {
        render_item_line(out, observed_at, item)?;
    }
    if value["has_more"] == true {
        writeln!(
            out,
            "(showing subset of {} open tasks in phase {phase_id})",
            in_process + queued
        )
        .map_err(failure)?;
    }
    Ok(())
}

fn open_browser(url: &str) -> Result<()> {
    let launcher = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let mut child = Command::new(launcher)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failure("could not open the status dashboard in the system browser"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}
