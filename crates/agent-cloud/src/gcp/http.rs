//! Deadline-bounded Compute Engine transport and read-only inventory probe.

use std::{
    collections::HashSet,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

use super::ComputeTransport;

const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const MAX_REQUEST: usize = 64 * 1024;
const MAX_TOKEN: usize = 16 * 1024;
const MAX_PAGES: usize = 100;

pub struct GcloudTransport {
    project: String,
    insert: Option<InsertScope>,
}

struct InsertScope {
    zone: String,
    service_account: String,
}

impl GcloudTransport {
    pub fn read_only(project: &str) -> Option<Self> {
        project_id(project).then(|| Self {
            project: project.into(),
            insert: None,
        })
    }

    /// Enable instance insertion with the reviewed service account in one zone.
    pub fn reviewed_insert(project: &str, zone: &str, service_account: &str) -> Option<Self> {
        let mut transport = Self::read_only(project)?;
        let (account, domain) = service_account.split_once('@')?;
        let account_project = domain.strip_suffix(".iam.gserviceaccount.com")?;
        if !zone_id(zone) || !project_id(account) || !project_id(account_project) {
            return None;
        }
        transport.insert = Some(InsertScope {
            zone: zone.into(),
            service_account: service_account.into(),
        });
        Some(transport)
    }

    fn request(&self, path: &str, body: Option<&Value>, deadline: Instant) -> Option<Value> {
        let mut auth = Command::new("gcloud");
        auth.args(["auth", "print-access-token", "--quiet"]);
        if let Some(scope) = &self.insert {
            auth.env_remove("CLOUDSDK_AUTH_ACCESS_TOKEN")
                .env_remove("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE");
            auth.arg(format!(
                "--impersonate-service-account={}",
                scope.service_account
            ));
        }
        let token = bounded_output(auth, &[], MAX_TOKEN, deadline)?;
        let token = std::str::from_utf8(&token).ok()?.trim_ascii();
        if token.is_empty()
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte))
        {
            return None;
        }

        let mut config = format!("header = \"Authorization: Bearer {token}\"\n");
        if let Some(body) = body {
            let body = serde_json::to_string(body).ok()?;
            if body.len() > MAX_REQUEST || !body.starts_with('{') {
                return None;
            }
            let escaped = body.replace('\\', "\\\\").replace('"', "\\\"");
            config.push_str("header = \"Content-Type: application/json\"\n");
            config.push_str(&format!("data-binary = \"{escaped}\"\n"));
        }

        let mut curl = Command::new("curl");
        curl.args([
            "--disable",
            "--silent",
            "--fail",
            "--globoff",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--max-redirs",
            "0",
            "--max-time",
            &format!("{:.3}", remaining(deadline)?.as_secs_f64().max(0.001)),
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
            "--url",
            &format!(
                "https://compute.googleapis.com/compute/v1/projects/{}/{path}",
                self.project
            ),
        ]);
        let response = bounded_output(curl, config.as_bytes(), MAX_RESPONSE, deadline)?;
        let (body, status) = response.split_at_checked(response.len().checked_sub(3)?)?;
        if status != b"200" {
            return None;
        }
        let response: Value = serde_json::from_slice(body).ok()?;
        (Instant::now() < deadline && response.is_object()).then_some(response)
    }
}

impl ComputeTransport for GcloudTransport {
    fn project(&self) -> &str {
        &self.project
    }

    fn get(&mut self, path: &str, deadline: Instant) -> Option<Value> {
        if !allowed_get(path, self.insert.as_ref().map(|scope| scope.zone.as_str())) {
            return None;
        }
        self.request(path, None, deadline)
    }

    fn insert(&mut self, path: &str, body: &Value, deadline: Instant) -> Option<Value> {
        let scope = self.insert.as_ref()?;
        let id = path.strip_prefix(&format!("zones/{}/instances?requestId=", scope.zone))?;
        if !uuid(id) || !body.is_object() {
            return None;
        }
        self.request(path, Some(body), deadline)
    }
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
}

fn bounded_output(
    mut command: Command,
    input: &[u8],
    limit: usize,
    deadline: Instant,
) -> Option<Vec<u8>> {
    remaining(deadline)?;
    let mut child = command
        .process_group(0)
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut reaped = false;
    let result = (|| {
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take()?;
        nonblocking(stdout.as_raw_fd())?;
        if let Some(writer) = stdin.as_ref() {
            nonblocking(writer.as_raw_fd())?;
        }
        let mut pending = input;
        let mut response = Vec::new();
        let mut buffer = [0; 16 * 1024];
        let mut eof = false;
        loop {
            remaining(deadline)?;
            if let Some(writer) = stdin.as_mut() {
                match writer.write(pending) {
                    Ok(0) => return None,
                    Ok(written) => pending = &pending[written..],
                    Err(error) if retry_io(&error) => {}
                    Err(_) => return None,
                }
                if pending.is_empty() {
                    stdin.take();
                }
            }
            match stdout.read(&mut buffer) {
                Ok(0) => eof = true,
                Ok(count) if response.len() + count <= limit => {
                    response.extend_from_slice(&buffer[..count]);
                    continue;
                }
                Ok(_) => return None,
                Err(error) if retry_io(&error) => {}
                Err(_) => return None,
            }
            if eof && let Some(status) = child.try_wait().ok()? {
                reaped = true;
                return (status.success() && pending.is_empty()).then_some(response);
            }
            thread::sleep(remaining(deadline)?.min(Duration::from_millis(5)));
        }
    })();
    if result.is_none() && !reaped {
        // The private process group includes subprocesses that could retain the pipes.
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
        let _ = child.wait();
    }
    result
}

fn nonblocking(fd: std::os::fd::RawFd) -> Option<()> {
    // Preserve the existing descriptor flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    (flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0)
        .then_some(())
}

fn retry_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

fn project_id(value: &str) -> bool {
    (6..=30).contains(&value.len()) && resource_name(value)
}

fn zone_id(value: &str) -> bool {
    value.rsplit_once('-').is_some_and(|(region, suffix)| {
        resource_name(region)
            && region.as_bytes().last().is_some_and(u8::is_ascii_digit)
            && suffix.len() == 1
            && suffix.as_bytes()[0].is_ascii_lowercase()
    })
}

fn resource_name(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn numeric_id(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|id| id > 0 && id.to_string() == value)
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value != "00000000-0000-0000-0000-000000000000"
        && value.bytes().enumerate().all(|(i, byte)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn page_token_query(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'%' if bytes
                .get(cursor + 1..cursor + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)) =>
            {
                cursor += 3
            }
            byte if unreserved(byte) => cursor += 1,
            _ => return false,
        }
    }
    !value.is_empty() && value.len() <= 16 * 1024
}

fn allowed_get(value: &str, pinned_zone: Option<&str>) -> bool {
    let (path, query) = value
        .split_once('?')
        .map_or((value, None), |(path, query)| (path, Some(query)));
    let segments: Vec<_> = path.split('/').collect();
    match segments.as_slice() {
        ["global", "images", id] => query.is_none() && (resource_name(id) || numeric_id(id)),
        ["aggregated", "instances"] if pinned_zone.is_none() => query.is_some_and(|query| {
            query == "returnPartialSuccess=true"
                || query
                    .strip_prefix("returnPartialSuccess=true&pageToken=")
                    .is_some_and(page_token_query)
        }),
        ["zones", zone, rest @ ..]
            if zone_id(zone) && pinned_zone.is_none_or(|pin| pin == *zone) =>
        {
            match rest {
                ["instances"] => query.is_none_or(|query| {
                    query
                        .strip_prefix("pageToken=")
                        .is_some_and(page_token_query)
                }),
                ["instances" | "disks", id] => {
                    query.is_none() && (resource_name(id) || numeric_id(id))
                }
                ["operations"] => query.is_some_and(|query| {
                    query
                        .strip_prefix("filter=clientOperationId%20%3D%20")
                        .is_some_and(uuid)
                        || query
                            .strip_prefix("filter=targetId%20%3D%20")
                            .is_some_and(numeric_id)
                }),
                _ => false,
            }
        }
        _ => false,
    }
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

fn encode_page_token(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if unreserved(byte) {
            encoded.push(byte.into());
        } else {
            use std::fmt::Write;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct InventoryCount {
    pub instances: usize,
    pub managed_instances: usize,
}

/// Scan complete pages and return counts without exposing inventory names.
pub fn probe_inventory(
    transport: &mut impl ComputeTransport,
    zone: Option<&str>,
    deadline: Instant,
) -> Option<InventoryCount> {
    if zone.is_some_and(|zone| !zone_id(zone)) {
        return None;
    }
    let base = zone.map_or_else(
        || "aggregated/instances?returnPartialSuccess=true".to_string(),
        |zone| format!("zones/{zone}/instances"),
    );
    let separator = if zone.is_some() { '?' } else { '&' };
    let mut path = base.clone();
    let mut seen = HashSet::new();
    let mut count = InventoryCount::default();
    for _ in 0..MAX_PAGES {
        remaining(deadline)?;
        let page = transport.get(&path, deadline)?;
        remaining(deadline)?;
        let page = page.as_object()?;
        if page.contains_key("unreachables") && !page.get("unreachables")?.as_array()?.is_empty() {
            return None;
        }
        if page.contains_key("error") {
            return None;
        }
        check_warning(page.get("warning"))?;
        if let Some(items) = page.get("items") {
            if zone.is_some() {
                count_instances(items, &mut count)?;
            } else {
                for scope in items.as_object()?.values() {
                    let scope = scope.as_object()?;
                    check_warning(scope.get("warning"))?;
                    if let Some(instances) = scope.get("instances") {
                        count_instances(instances, &mut count)?;
                    } else if !scope.contains_key("warning") {
                        return None;
                    }
                }
            }
        } else if !page.contains_key("warning") {
            let kind = if zone.is_some() {
                "compute#instanceList"
            } else {
                "compute#instanceAggregatedList"
            };
            if page.get("kind")?.as_str()? != kind {
                return None;
            }
        }
        let Some(next) = page.get("nextPageToken") else {
            return Some(count);
        };
        let next = next.as_str()?;
        if next.is_empty() {
            return Some(count);
        }
        if next.len() > 4096 || !seen.insert(next.to_string()) {
            return None;
        }
        path = format!("{base}{separator}pageToken={}", encode_page_token(next));
    }
    None
}

fn check_warning(warning: Option<&Value>) -> Option<()> {
    if let Some(warning) = warning
        && warning.get("code")?.as_str()? != "NO_RESULTS_ON_PAGE"
    {
        return None;
    }
    Some(())
}

fn count_instances(instances: &Value, count: &mut InventoryCount) -> Option<()> {
    for instance in instances.as_array()? {
        let instance = instance.as_object()?;
        count.instances += 1;
        if let Some(labels) = instance.get("labels") {
            let labels = labels.as_object()?;
            if let Some(managed) = labels.get("tix-managed")
                && managed.as_str()? == "true"
            {
                count.managed_instances += 1;
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_terminates_a_process_group_with_open_pipes() {
        let mut child = Command::new("/bin/sh");
        child.args(["-c", "sleep 20 & wait"]);
        let start = Instant::now();
        assert!(bounded_output(child, &[], 16, start + Duration::from_millis(50)).is_none());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
