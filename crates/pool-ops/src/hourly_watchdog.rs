//! Watchdog crontab manipulation and launchd due-check matching
//! `deploy/hourly-build-check/watchdog-crontab.py` and `cron-check.py`.

use std::{fs, path::Path, time::Duration};

use serde_json::{Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{current_uid, run_with_deadline},
    supervision,
};

pub const LEGACY_MINUTE: &[u8] = b"12";
pub const CADENCE_MINUTE: &[u8] = b"2-59/5";
pub const LAUNCHD_LABEL: &str = "org.epiphytic.tixology.hourly-build-check";

fn is_hws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_leading_ws(bytes: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    &bytes[i..]
}

/// Match Python `VARIABLE = re.compile(rb"^[A-Za-z_][A-Za-z_0-9]*[ \t]*=")`.
fn is_variable_line(active: &[u8]) -> bool {
    let Some(&first) = active.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    let mut i = 1;
    while i < active.len() && (active[i].is_ascii_alphanumeric() || active[i] == b'_') {
        i += 1;
    }
    while i < active.len() && is_hws(active[i]) {
        i += 1;
    }
    i < active.len() && active[i] == b'='
}

/// Match Python `SCRIPT = re.compile(rb'''/cron-check\.py(?=[ \t'";&|<>%\n]|$)''')`.
fn has_script_token(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"/cron-check.py";
    let mut start = 0;
    while let Some(pos) = bytes[start..]
        .windows(NEEDLE.len())
        .position(|w| w == NEEDLE)
    {
        let end = start + pos + NEEDLE.len();
        if end == bytes.len()
            || matches!(
                bytes[end],
                b' ' | b'\t' | b'\'' | b'"' | b';' | b'&' | b'|' | b'<' | b'>' | b'%' | b'\n'
            )
        {
            return true;
        }
        start += pos + 1;
    }
    false
}

/// Match Python `ROW = re.compile(rb"^[ \t]*(?P<minute>[^ \t]+)(?:[ \t]+\*){4}[ \t]+(?P<command>.+)\n$")`.
/// Returns `(minute_start, minute_end, command_slice)`.
fn parse_row(line: &[u8]) -> Option<(usize, usize, &[u8])> {
    let body = line.strip_suffix(b"\n")?;
    let mut i = 0;
    while i < body.len() && is_hws(body[i]) {
        i += 1;
    }
    let min_start = i;
    while i < body.len() && !is_hws(body[i]) {
        i += 1;
    }
    let min_end = i;
    if min_start == min_end {
        return None;
    }
    for _ in 0..4 {
        let ws_start = i;
        while i < body.len() && is_hws(body[i]) {
            i += 1;
        }
        if i == ws_start || i >= body.len() || body[i] != b'*' {
            return None;
        }
        i += 1;
    }
    let ws_start = i;
    while i < body.len() && is_hws(body[i]) {
        i += 1;
    }
    if i == ws_start || i >= body.len() {
        return None;
    }
    let cmd = &body[i..];
    if cmd.is_empty() || cmd.contains(&b'\n') {
        return None;
    }
    Some((min_start, min_end, cmd))
}

/// Match Python `splitlines(keepends=True)` for crontab byte lines ending in `\n`.
fn split_lines_keepends(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (idx, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines.push(&data[start..=idx]);
            start = idx + 1;
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

pub fn validate_command(command: &[u8]) -> PoolResult<()> {
    if !has_script_token(command)
        || command != trim_leading_ws(command)
        || command.iter().any(|&b| matches!(b, b'\n' | b'\r' | b'\0'))
    {
        return Err(PoolOpsError::new(
            "invalid_input",
            "supply the exact cron-check.py command",
        ));
    }
    Ok(())
}

type WatchdogSpan = (usize, usize, usize);

fn find_watchdog(data: &[u8], command: &[u8]) -> PoolResult<(Vec<Vec<u8>>, Option<WatchdogSpan>)> {
    if !data.is_empty() && !data.ends_with(b"\n") {
        return Err(PoolOpsError::new(
            "invalid_input",
            "crontab must end with a newline",
        ));
    }
    let lines: Vec<Vec<u8>> = split_lines_keepends(data)
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    let mut found = None;
    for (index, line) in lines.iter().enumerate() {
        let active = trim_leading_ws(line);
        if active.starts_with(b"#") || is_variable_line(active) || !has_script_token(active) {
            continue;
        }
        let Some((m_start, m_end, row_cmd)) = parse_row(line) else {
            return Err(PoolOpsError::new(
                "invalid_input",
                "unexpected watchdog entry",
            ));
        };
        let minute = &line[m_start..m_end];
        if row_cmd != command || (minute != LEGACY_MINUTE && minute != CADENCE_MINUTE) {
            return Err(PoolOpsError::new(
                "invalid_input",
                "unexpected watchdog entry",
            ));
        }
        if found.is_some() {
            return Err(PoolOpsError::new(
                "invalid_input",
                "multiple watchdog entries",
            ));
        }
        found = Some((index, m_start, m_end));
    }
    Ok((lines, found))
}

/// Transform a crontab byte buffer for `provision`, `upgrade`, or `restore`.
pub fn prepare(
    action: &str,
    data: &[u8],
    command: &[u8],
    previous: Option<&[u8]>,
) -> PoolResult<Vec<u8>> {
    let (mut lines, found) = find_watchdog(data, command)?;
    match action {
        "provision" => match found {
            None => {
                let mut line = Vec::with_capacity(CADENCE_MINUTE.len() + 9 + command.len() + 1);
                line.extend_from_slice(CADENCE_MINUTE);
                line.extend_from_slice(b" * * * * ");
                line.extend_from_slice(command);
                line.push(b'\n');
                lines.push(line);
            }
            Some((index, m_start, m_end)) => {
                if &lines[index][m_start..m_end] != CADENCE_MINUTE {
                    return Err(PoolOpsError::new(
                        "invalid_input",
                        "legacy watchdog entry exists; use upgrade",
                    ));
                }
            }
        },
        "upgrade" => {
            let Some((index, m_start, m_end)) = found else {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "watchdog entry is missing",
                ));
            };
            let mut updated = Vec::with_capacity(lines[index].len() + CADENCE_MINUTE.len());
            updated.extend_from_slice(&lines[index][..m_start]);
            updated.extend_from_slice(CADENCE_MINUTE);
            updated.extend_from_slice(&lines[index][m_end..]);
            lines[index] = updated;
        }
        "restore" => {
            let prev = previous.ok_or_else(|| {
                PoolOpsError::new("invalid_input", "use --previous only for restore")
            })?;
            let (old_lines, old_found) = find_watchdog(prev, command)?;
            let old_line = old_found.map(|(idx, _, _)| &old_lines[idx]);
            match found {
                None => {
                    if old_line.is_some() {
                        return Err(PoolOpsError::new(
                            "invalid_input",
                            "watchdog entry is missing",
                        ));
                    }
                }
                Some((index, m_start, m_end)) => {
                    if old_line.is_some_and(|ol| ol == &lines[index]) {
                        return Ok(data.to_vec());
                    }
                    if &lines[index][m_start..m_end] != CADENCE_MINUTE {
                        return Err(PoolOpsError::new(
                            "invalid_input",
                            "watchdog entry differs from installed cadence",
                        ));
                    }
                    match old_line {
                        None => {
                            lines.remove(index);
                        }
                        Some(ol) => {
                            lines[index] = ol.clone();
                        }
                    }
                }
            }
        }
        _ => {
            return Err(PoolOpsError::new(
                "invalid_input",
                "action must be provision, upgrade, or restore",
            ));
        }
    }
    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(&line);
    }
    Ok(out)
}

pub fn is_kick_due(result: &Value, now: f64) -> bool {
    supervision::kick_due(result, now)
}

/// Kick the launchd hourly build check job if verification or a retry is due.
pub fn cron_check(state_dir: &Path, now: f64, launchctl: &Path) -> PoolResult<bool> {
    let result: Value = fs::read(state_dir.join("latest-check.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_else(|| json!({}));
    if !supervision::kick_due(&result, now) {
        return Ok(false);
    }
    let target = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
    let out = run_with_deadline(
        &launchctl.to_string_lossy(),
        &["kickstart".to_owned(), target],
        None,
        Duration::from_secs(30),
    )?;
    if out.timed_out || out.status != 0 {
        return Err(PoolOpsError::new(
            "subprocess_failed",
            format!("launchctl kickstart failed (exit {})", out.status),
        ));
    }
    Ok(true)
}
