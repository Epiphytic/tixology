//! Deadline-bounded Compute Engine transport and read-only inventory probe.

use std::{
    collections::HashSet,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
    credentials: InsertCredentials,
}

enum InsertCredentials {
    Impersonated(String),
    Disposable { account: String, attempted: bool },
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
            credentials: InsertCredentials::Impersonated(service_account.into()),
        });
        Some(transport)
    }

    /// Use an explicitly selected operator account for one disposable smoke-test insert.
    pub fn disposable_test(project: &str, zone: &str, account: &str) -> Option<Self> {
        let mut transport = Self::read_only(project)?;
        let (local, domain) = account.split_once('@')?;
        if !zone_id(zone)
            || account.len() > 254
            || local.is_empty()
            || local.len() > 64
            || !local.as_bytes()[0].is_ascii_alphanumeric()
            || !local
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
            || !domain.contains('.')
            || !domain.split('.').all(resource_name)
            || domain.ends_with(".gserviceaccount.com")
        {
            return None;
        }
        transport.insert = Some(InsertScope {
            zone: zone.into(),
            credentials: InsertCredentials::Disposable {
                account: account.into(),
                attempted: false,
            },
        });
        Some(transport)
    }

    fn request_path<'a>(&'a self, path: &'a str) -> (&'a str, &'a str) {
        if let Some(image) = path.strip_prefix("public/debian-cloud/") {
            return ("debian-cloud", image);
        }
        (&self.project, path)
    }

    fn disposable_body(&self, body: &Value, now: u64) -> Option<()> {
        let zone = &self.insert.as_ref()?.zone;
        let zonal = format!("projects/{}/zones/{zone}", self.project);
        if !only_fields(
            body,
            &[
                "name",
                "machineType",
                "labels",
                "metadata",
                "disks",
                "networkInterfaces",
                "serviceAccounts",
                "canIpForward",
                "scheduling",
            ],
        ) || !resource_name(body["name"].as_str()?)
            || body["machineType"] != format!("{zonal}/machineTypes/e2-micro")
            || !body["serviceAccounts"].as_array()?.is_empty()
            || body["canIpForward"] != false
        {
            return None;
        }
        let [disk] = body["disks"].as_array()?.as_slice() else {
            return None;
        };
        let params = &disk["initializeParams"];
        let image = params["sourceImage"]
            .as_str()?
            .strip_prefix("projects/debian-cloud/global/images/")?;
        if !only_fields(disk, &["autoDelete", "boot", "initializeParams"])
            || disk["autoDelete"] != true
            || disk["boot"] != true
            || !only_fields(params, &["diskType", "diskSizeGb", "sourceImage", "labels"])
            || params["diskType"] != format!("{zonal}/diskTypes/pd-standard")
            || !(1..=10).contains(&params["diskSizeGb"].as_str()?.parse::<u32>().ok()?)
            || !resource_name(image)
            || !image.starts_with("debian-")
        {
            return None;
        }
        if let Some(labels) = params.get("labels") {
            let expected_fence = body["name"].as_str()?.strip_prefix("tix-")?;
            if !only_fields(labels, &["tix-managed", "tix-fence"])
                || labels["tix-managed"] != "true"
                || labels["tix-fence"] != expected_fence
                || body
                    .get("labels")
                    .is_some_and(|instance_labels| instance_labels != labels)
            {
                return None;
            }
        }
        let [network] = body["networkInterfaces"].as_array()?.as_slice() else {
            return None;
        };
        let (region, _) = zone.rsplit_once('-')?;
        let subnet = format!("projects/{}/regions/{region}/subnetworks/", self.project);
        if !only_fields(network, &["subnetwork", "stackType"])
            || network["stackType"] != "IPV4_ONLY"
            || !resource_name(network["subnetwork"].as_str()?.strip_prefix(&subnet)?)
        {
            return None;
        }
        let metadata = &body["metadata"];
        if !only_fields(metadata, &["items"]) {
            return None;
        }
        let items = metadata["items"].as_array()?;
        let mut keys = HashSet::new();
        for item in items {
            let key = item["key"].as_str()?;
            let value = item["value"].as_str()?;
            let approved = match key {
                "block-project-ssh-keys" => value == "TRUE",
                "tix-units" => value == "1",
                "tix-create-token" => crate::identifier(value),
                _ => false,
            };
            if !only_fields(item, &["key", "value"]) || !approved || !keys.insert(key) {
                return None;
            }
        }
        if keys.len() != 3 {
            return None;
        }
        let schedule = &body["scheduling"];
        let expires = canonical_utc_ms(schedule["terminationTime"].as_str()?)?;
        (only_fields(schedule, &["terminationTime", "instanceTerminationAction"])
            && schedule["instanceTerminationAction"] == "DELETE"
            && now < expires
            && expires - now <= 300_000)
            .then_some(())
    }

    fn request(&self, path: &str, body: Option<&Value>, deadline: Instant) -> Option<Value> {
        let mut auth = Command::new("gcloud");
        auth.args(["auth", "print-access-token", "--quiet"]);
        if let Some(scope) = &self.insert {
            auth.env_remove("CLOUDSDK_AUTH_ACCESS_TOKEN")
                .env_remove("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE");
            match &scope.credentials {
                InsertCredentials::Impersonated(service_account) => {
                    auth.arg(format!("--impersonate-service-account={service_account}"));
                }
                InsertCredentials::Disposable { account, .. } => {
                    auth.arg(format!("--account={account}"))
                        .env("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "")
                        .env("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "")
                        .env("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "");
                }
            }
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

        let (project, path) = self.request_path(path);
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
            &format!("https://compute.googleapis.com/compute/v1/projects/{project}/{path}"),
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
        if let InsertCredentials::Disposable { attempted, .. } = scope.credentials {
            if attempted {
                return None;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_millis()
                .try_into()
                .ok()?;
            self.disposable_body(body, now)?;
            let InsertCredentials::Disposable { attempted, .. } =
                &mut self.insert.as_mut()?.credentials
            else {
                return None;
            };
            // Consume the attempt before dispatch because a timeout can hide acceptance.
            *attempted = true;
        }
        self.request(path, Some(body), deadline)
    }
}

fn only_fields(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
}

fn canonical_utc_ms(value: &str) -> Option<u64> {
    if value.len() != 24 || !value.is_ascii() {
        return None;
    }
    // Zero initializes the optional tm fields before timegm computes UTC seconds.
    let mut calendar: libc::tm = unsafe { std::mem::zeroed() };
    calendar.tm_year = value.get(0..4)?.parse::<i32>().ok()?.checked_sub(1900)?;
    calendar.tm_mon = value.get(5..7)?.parse::<i32>().ok()?.checked_sub(1)?;
    calendar.tm_mday = value.get(8..10)?.parse().ok()?;
    calendar.tm_hour = value.get(11..13)?.parse().ok()?;
    calendar.tm_min = value.get(14..16)?.parse().ok()?;
    calendar.tm_sec = value.get(17..19)?.parse().ok()?;
    let seconds: u64 = unsafe { libc::timegm(&mut calendar) }.try_into().ok()?;
    let millis = seconds
        .checked_mul(1_000)?
        .checked_add(value.get(20..23)?.parse().ok()?)?;
    (super::format_utc_timestamp_ms(millis)?.as_str() == value).then_some(millis)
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

pub(crate) fn project_id(value: &str) -> bool {
    (6..=30).contains(&value.len()) && resource_name(value)
}

fn zone_id(value: &str) -> bool {
    value.rsplit_once('-').is_some_and(|(region, suffix)| {
        resource_name(region)
            && region.as_bytes().last().is_some_and(u8::is_ascii_digit)
            && zone_suffix(suffix)
    })
}

fn zone_suffix(suffix: &str) -> bool {
    match suffix.as_bytes() {
        [letter] => letter.is_ascii_lowercase(),
        [b'a', b'i', digits @ .., letter] => {
            letter.is_ascii_lowercase()
                && !digits.is_empty()
                && digits.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

fn region_id(value: &str) -> bool {
    resource_name(value)
        && value.contains('-')
        && value.as_bytes().last().is_some_and(u8::is_ascii_digit)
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

pub fn allowed_get(value: &str, pinned_zone: Option<&str>) -> bool {
    let (path, query) = value
        .split_once('?')
        .map_or((value, None), |(path, query)| (path, Some(query)));
    let segments: Vec<_> = path.split('/').collect();
    match segments.as_slice() {
        ["public", "debian-cloud", "global", "images", name] => {
            query.is_none() && resource_name(name)
        }
        ["global", "images", id] => query.is_none() && (resource_name(id) || numeric_id(id)),
        ["aggregated", "instances" | "disks"] if pinned_zone.is_none() => {
            query.is_some_and(|query| {
                query == "returnPartialSuccess=true"
                    || query
                        .strip_prefix("returnPartialSuccess=true&pageToken=")
                        .is_some_and(page_token_query)
            })
        }
        ["zones", zone, rest @ ..]
            if zone_id(zone) && pinned_zone.is_none_or(|pin| pin == *zone) =>
        {
            match rest {
                ["instances" | "disks"] => query.is_none_or(|query| {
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
    let mut count = InventoryCount::default();
    let project = transport.project().to_owned();
    scan_pages(
        transport,
        Some(&project),
        zone,
        InventoryKind::Instances,
        deadline,
        |items| {
            for item in items {
                count.instances += 1;
                count.managed_instances += usize::from(managed(item)?);
            }
            Some(())
        },
    )?;
    Some(count)
}

#[derive(Clone, Copy)]
enum InventoryKind {
    Instances,
    Disks,
}

impl InventoryKind {
    fn collection(self) -> &'static str {
        match self {
            Self::Instances => "instances",
            Self::Disks => "disks",
        }
    }

    fn list_kind(self, zonal: bool) -> &'static str {
        match (self, zonal) {
            (Self::Instances, true) => "compute#instanceList",
            (Self::Instances, false) => "compute#instanceAggregatedList",
            (Self::Disks, true) => "compute#diskList",
            (Self::Disks, false) => "compute#diskAggregatedList",
        }
    }
}

fn next_token(page: &Value) -> Option<Option<&str>> {
    let Some(token) = page.get("nextPageToken") else {
        return Some(None);
    };
    let token = token.as_str()?;
    (token.len() <= 4096).then_some(Some(token).filter(|token| !token.is_empty()))
}

fn scan_pages(
    transport: &mut impl ComputeTransport,
    project: Option<&str>,
    zone: Option<&str>,
    kind: InventoryKind,
    deadline: Instant,
    mut visit: impl FnMut(Vec<&Value>) -> Option<()>,
) -> Option<()> {
    if zone.is_some_and(|zone| !zone_id(zone)) {
        return None;
    }
    let collection = kind.collection();
    let base = zone.map_or_else(
        || format!("aggregated/{collection}?returnPartialSuccess=true"),
        |zone| format!("zones/{zone}/{collection}"),
    );
    let separator = if zone.is_some() { '?' } else { '&' };
    let mut path = base.clone();
    let mut seen = HashSet::new();
    for _ in 0..MAX_PAGES {
        remaining(deadline)?;
        let page = transport.get(&path, deadline)?;
        visit(page_resources(&page, project, zone, kind)?)?;
        remaining(deadline)?;
        let Some(token) = next_token(&page)? else {
            return Some(());
        };
        if !seen.insert(token.to_owned()) {
            return None;
        }
        path = format!("{base}{separator}pageToken={}", encode_page_token(token));
    }
    None
}

fn complete_scope(page: &Value) -> Option<()> {
    page.as_object()?;
    if page.get("error").is_some()
        || page
            .get("unreachables")
            .is_some_and(|value| value.as_array().is_none_or(|zones| !zones.is_empty()))
    {
        return None;
    }
    check_warning(page.get("warning"))
}

fn page_items<'a>(
    pages: &'a [Value],
    project: Option<&str>,
    zone: Option<&str>,
    kind: InventoryKind,
) -> Option<Vec<&'a Value>> {
    if !(1..=MAX_PAGES).contains(&pages.len()) {
        return None;
    }
    let mut seen = HashSet::new();
    let mut resources = Vec::new();
    for (index, page) in pages.iter().enumerate() {
        let next = next_token(page)?;
        if next.is_some() != (index + 1 < pages.len())
            || next.is_some_and(|token| !seen.insert(token))
        {
            return None;
        }
        resources.extend(page_resources(page, project, zone, kind)?);
    }
    Some(resources)
}

fn page_resources<'a>(
    page: &'a Value,
    project: Option<&str>,
    zone: Option<&str>,
    kind: InventoryKind,
) -> Option<Vec<&'a Value>> {
    complete_scope(page)?;
    let expected_kind = kind.list_kind(zone.is_some());
    if page.get("kind").is_some_and(|value| value != expected_kind) {
        return None;
    }
    list_link(page.get("selfLink"), project, zone, Some(kind))?;
    let mut resources = Vec::new();
    match page.get("items") {
        Some(items) if zone.is_some() => resources.extend(items.as_array()?),
        Some(items) => {
            for (key, scope) in items.as_object()? {
                let (scope_type, location) = key.split_once('/')?;
                if !valid_location(kind, scope_type, location) {
                    return None;
                }
                complete_scope(scope)?;
                if let Some(items) = scope.get(kind.collection()) {
                    for item in items.as_array()? {
                        let (_, actual) = resource_scope(item, kind, project, None)?;
                        if actual.is_some_and(|actual| actual != (scope_type, location)) {
                            return None;
                        }
                        resources.push(item);
                    }
                } else if scope.get("warning").is_none() {
                    return None;
                }
            }
        }
        None if page.get("warning").is_none() && page["kind"] != expected_kind => return None,
        None => {}
    }
    Some(resources)
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct PostExpiryInventoryReport {
    pub project: Option<String>,
    pub zone: Option<String>,
    pub instances: usize,
    pub managed_instances: usize,
    pub disks: usize,
    pub managed_disks: usize,
    pub leftover_managed_instance_ids: Vec<String>,
    pub leftover_managed_disk_ids: Vec<String>,
    pub matched_expected_absent_ids: Vec<String>,
    pub clean: bool,
}

pub fn probe_full_inventory(
    transport: &mut impl ComputeTransport,
    zone: Option<&str>,
    expected_absent_ids: &[String],
    deadline: Instant,
) -> Option<PostExpiryInventoryReport> {
    let project = transport.project().to_owned();
    let mut scan = InventoryScan::new(zone, Some(&project), expected_absent_ids)?;
    scan_pages(
        transport,
        Some(&project),
        zone,
        InventoryKind::Instances,
        deadline,
        |items| scan.instances(items),
    )?;
    scan_pages(
        transport,
        Some(&project),
        zone,
        InventoryKind::Disks,
        deadline,
        |items| scan.disks(items),
    )?;
    let report = scan.finish();
    remaining(deadline)?;
    Some(report)
}

pub fn evaluate_inventory_pages(
    instance_pages: &[Value],
    disk_pages: &[Value],
    zone: Option<&str>,
    expected_absent_ids: &[String],
) -> Option<PostExpiryInventoryReport> {
    evaluate_inventory(
        page_items(instance_pages, None, zone, InventoryKind::Instances)?,
        page_items(disk_pages, None, zone, InventoryKind::Disks)?,
        zone,
        None,
        expected_absent_ids,
    )
}

pub fn evaluate_inventory_snapshot_json(
    raw: &str,
    zone: Option<&str>,
    expected_absent_ids: &[String],
) -> Option<PostExpiryInventoryReport> {
    evaluate_inventory_snapshot_json_for_project(raw, None, zone, expected_absent_ids)
}

pub fn evaluate_inventory_snapshot_json_for_project(
    raw: &str,
    project: Option<&str>,
    zone: Option<&str>,
    expected_absent_ids: &[String],
) -> Option<PostExpiryInventoryReport> {
    inventory_snapshot(raw, project, zone, false, expected_absent_ids)
}

pub fn evaluate_inventory_snapshot_json_all_zones(
    raw: &str,
    project: Option<&str>,
    expected_absent_ids: &[String],
) -> Option<PostExpiryInventoryReport> {
    inventory_snapshot(raw, project, None, true, expected_absent_ids)
}

fn inventory_snapshot(
    raw: &str,
    project: Option<&str>,
    zone: Option<&str>,
    all_zones: bool,
    expected_absent_ids: &[String],
) -> Option<PostExpiryInventoryReport> {
    let snapshot: Value = serde_json::from_str(raw).ok()?;
    let mut project = project;
    let mut zone = zone;
    if let Some(value) = snapshot.get("project") {
        let value = value.as_str().filter(|value| project_id(value))?;
        if project.is_some_and(|expected| expected != value) {
            return None;
        }
        project = Some(value);
    }
    if let Some(value) = snapshot.get("zone") {
        let value = value.as_str().filter(|value| zone_id(value))?;
        if all_zones || zone.is_some_and(|expected| expected != value) {
            return None;
        }
        zone = Some(value);
    }
    project = list_link(snapshot.get("selfLink"), project, zone, None)?;
    let list = |kind: InventoryKind, page_key| {
        let items = match (snapshot.get(kind.collection()), snapshot.get(page_key)) {
            (Some(items), None) | (None, Some(items)) => items.as_array()?,
            _ => return None,
        };
        if snapshot.get(page_key).is_some()
            || items.iter().any(|item| {
                ["items", "nextPageToken", "warning", "error", "unreachables"]
                    .iter()
                    .any(|field| item.get(field).is_some())
                    || item["kind"] == kind.list_kind(true)
                    || item["kind"] == kind.list_kind(false)
            })
        {
            page_items(items, project, zone, kind)
        } else {
            Some(items.iter().collect())
        }
    };
    complete_scope(&snapshot)?;
    if snapshot.get("nextPageToken").is_some() {
        return None;
    }
    evaluate_inventory(
        list(InventoryKind::Instances, "instance_pages")?,
        list(InventoryKind::Disks, "disk_pages")?,
        zone,
        project,
        expected_absent_ids,
    )
}

fn evaluate_inventory(
    instances: Vec<&Value>,
    disks: Vec<&Value>,
    zone: Option<&str>,
    project: Option<&str>,
    expected_absent_ids: &[String],
) -> Option<PostExpiryInventoryReport> {
    let mut scan = InventoryScan::new(zone, project, expected_absent_ids)?;
    scan.instances(instances)?;
    scan.disks(disks)?;
    Some(scan.finish())
}

struct InventoryScan<'a> {
    project: Option<&'a str>,
    zone: Option<&'a str>,
    expected: HashSet<&'a str>,
    managed_links: HashSet<String>,
    managed_names: HashSet<(Option<String>, String)>,
    report: PostExpiryInventoryReport,
}

impl<'a> InventoryScan<'a> {
    fn new(
        zone: Option<&'a str>,
        project: Option<&'a str>,
        expected_ids: &'a [String],
    ) -> Option<Self> {
        if zone.is_some_and(|zone| !zone_id(zone))
            || project.is_some_and(|project| !project_id(project))
            || !expected_ids.iter().all(|id| numeric_id(id))
        {
            return None;
        }
        Some(Self {
            project,
            zone,
            expected: expected_ids.iter().map(String::as_str).collect(),
            managed_links: HashSet::new(),
            managed_names: HashSet::new(),
            report: PostExpiryInventoryReport {
                project: project.map(str::to_owned),
                zone: zone.map(str::to_owned),
                ..Default::default()
            },
        })
    }

    fn instances(&mut self, items: Vec<&Value>) -> Option<()> {
        self.report.instances += items.len();
        for instance in items {
            let (link, zone) =
                resource_scope(instance, InventoryKind::Instances, self.project, self.zone)?;
            let id = inventory_id(
                instance,
                &self.expected,
                &mut self.report.matched_expected_absent_ids,
            )?;
            if managed(instance)? {
                self.report.managed_instances += 1;
                self.report
                    .leftover_managed_instance_ids
                    .push(id?.into_owned());
                if let Some(link) = link {
                    self.managed_links.insert(link.to_owned());
                } else if let Some(name) =
                    instance["name"].as_str().filter(|name| resource_name(name))
                {
                    let zone = zone.map(|(_, zone)| zone).or(self.zone);
                    self.managed_names
                        .insert((zone.map(str::to_owned), name.to_owned()));
                }
            }
        }
        Some(())
    }

    fn disks(&mut self, items: Vec<&Value>) -> Option<()> {
        self.report.disks += items.len();
        for disk in items {
            resource_scope(disk, InventoryKind::Disks, self.project, self.zone)?;
            let mut is_managed = managed(disk)? || is_tix_managed_disk_name(disk);
            let id = inventory_id(
                disk,
                &self.expected,
                &mut self.report.matched_expected_absent_ids,
            )?;
            if let Some(users) = disk.get("users") {
                for user in users.as_array()? {
                    if let Some(link) = instance_link(user.as_str()?) {
                        let mut segments = link.split('/');
                        let user_project = segments.nth(1)?;
                        let user_zone = segments.nth(1)?;
                        let name = segments.nth(1)?;
                        is_managed |= self.managed_links.contains(link)
                            || (self.project.is_none_or(|project| project == user_project)
                                && (self
                                    .managed_names
                                    .contains(&(Some(user_zone.into()), name.into()))
                                    || self.managed_names.contains(&(None, name.into()))));
                    }
                }
            }
            if is_managed {
                self.report.managed_disks += 1;
                self.report.leftover_managed_disk_ids.push(id?.into_owned());
            }
        }
        Some(())
    }

    fn finish(mut self) -> PostExpiryInventoryReport {
        let report = &mut self.report;
        report.clean = report.managed_instances == 0
            && report.managed_disks == 0
            && report.matched_expected_absent_ids.is_empty();
        for ids in [
            &mut report.leftover_managed_instance_ids,
            &mut report.leftover_managed_disk_ids,
            &mut report.matched_expected_absent_ids,
        ] {
            ids.sort_unstable();
            ids.dedup();
        }
        self.report
    }
}

fn list_link<'a>(
    link: Option<&'a Value>,
    project: Option<&'a str>,
    zone: Option<&str>,
    kind: Option<InventoryKind>,
) -> Option<Option<&'a str>> {
    let Some(link) = link.filter(|link| !link.is_null()) else {
        return Some(project);
    };
    let parts: Vec<_> = compute_path(link.as_str()?).split('/').collect();
    let (actual, collection) = match parts.as_slice() {
        ["projects", actual, "zones", location, collection]
            if zone == Some(*location) && zone_id(location) =>
        {
            (*actual, *collection)
        }
        ["projects", actual, "aggregated", collection] if zone.is_none() => (*actual, *collection),
        _ => return None,
    };
    (project_id(actual)
        && project.is_none_or(|expected| expected == actual)
        && kind.map_or_else(
            || matches!(collection, "instances" | "disks"),
            |kind| collection == kind.collection(),
        ))
    .then_some(Some(actual))
}

fn valid_location(kind: InventoryKind, scope_type: &str, location: &str) -> bool {
    match scope_type {
        "zones" => zone_id(location),
        "regions" => matches!(kind, InventoryKind::Disks) && region_id(location),
        _ => false,
    }
}

type ResourceScope<'a> = (Option<&'a str>, Option<(&'a str, &'a str)>);

fn resource_scope<'a>(
    item: &'a Value,
    kind: InventoryKind,
    project: Option<&str>,
    zone: Option<&str>,
) -> Option<ResourceScope<'a>> {
    let mut link = None;
    let mut scope = None;
    let mut actual_project = project;
    let matches_location = |scope_type, location| {
        valid_location(kind, scope_type, location)
            && zone.is_none_or(|zone| scope_type == "zones" && zone == location)
    };
    if !item["selfLink"].is_null() {
        let path = compute_path(item["selfLink"].as_str()?);
        let parts: Vec<_> = path.split('/').collect();
        let [
            "projects",
            linked_project,
            scope_type,
            location,
            collection,
            name,
        ] = parts.as_slice()
        else {
            return None;
        };
        if *collection != kind.collection()
            || !resource_name(name)
            || !project_id(linked_project)
            || project.is_some_and(|project| project != *linked_project)
            || !matches_location(scope_type, location)
        {
            return None;
        }
        actual_project = Some(linked_project);
        link = Some(path);
        scope = Some((*scope_type, *location));
    }
    for (field, scope_type) in [("zone", "zones"), ("region", "regions")] {
        if item[field].is_null() {
            continue;
        }
        let raw = item[field].as_str()?;
        let parts: Vec<_> = compute_path(raw).split('/').collect();
        let location = match parts.as_slice() {
            ["projects", project, scope, location]
                if *scope == scope_type
                    && project_id(project)
                    && actual_project.is_none_or(|expected| expected == *project) =>
            {
                *location
            }
            [location] if *location == raw => *location,
            _ => return None,
        };
        if !matches_location(scope_type, location)
            || scope.is_some_and(|expected| expected != (scope_type, location))
        {
            return None;
        }
        scope = Some((scope_type, location));
    }
    Some((link, scope))
}

fn compute_path(link: &str) -> &str {
    link.strip_prefix("https://www.googleapis.com/compute/v1/")
        .or_else(|| link.strip_prefix("https://compute.googleapis.com/compute/v1/"))
        .unwrap_or(link)
}

fn instance_link(link: &str) -> Option<&str> {
    let path = compute_path(link);
    let mut segments = path.split('/');
    match (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) {
        (
            Some("projects"),
            Some(project),
            Some("zones"),
            Some(zone),
            Some("instances"),
            Some(name),
            None,
        ) if resource_name(project) && resource_name(zone) && resource_name(name) => Some(path),
        _ => None,
    }
}

fn inventory_id<'a>(
    item: &'a Value,
    expected: &HashSet<&str>,
    matches: &mut Vec<String>,
) -> Option<Option<std::borrow::Cow<'a, str>>> {
    use std::borrow::Cow;
    let id = match item.get("id") {
        Some(Value::String(id)) if numeric_id(id) => Some(Cow::Borrowed(id.as_str())),
        Some(Value::Number(id)) => Some(Cow::Owned(id.as_u64().filter(|id| *id > 0)?.to_string())),
        None if expected.is_empty() => None,
        _ => return None,
    };
    if let Some(id) = id.as_deref().filter(|id| expected.contains(*id)) {
        matches.push(id.into());
    }
    Some(id)
}

fn check_warning(warning: Option<&Value>) -> Option<()> {
    if let Some(warning) = warning
        && warning.get("code")?.as_str()? != "NO_RESULTS_ON_PAGE"
    {
        return None;
    }
    Some(())
}

fn managed(resource: &Value) -> Option<bool> {
    match resource.as_object()?.get("labels") {
        Some(labels) => match labels.as_object()?.get("tix-managed") {
            Some(label) => Some(label.as_str()? == "true"),
            None => Some(false),
        },
        None => Some(false),
    }
}

fn is_tix_managed_disk_name(resource: &Value) -> bool {
    resource["name"]
        .as_str()
        .and_then(|name| name.strip_prefix("tix-"))
        .is_some_and(|suffix| {
            suffix.len() == 59
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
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

#[cfg(test)]
mod disposable_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enforces_short_lived_disposable_shape() {
        let now = 1_800_000_000_000;
        let scope = disposable_fixture();
        let expiry = super::super::format_utc_timestamp_ms(now + 300_000).unwrap();
        let body = json!({
            "name": "tix-smoke",
            "machineType": "projects/reviewed-project/zones/us-central1-a/machineTypes/e2-micro",
            "disks": [{"autoDelete": true, "boot": true, "initializeParams": {
                "sourceImage": "projects/debian-cloud/global/images/debian-12-v20260101",
                "diskSizeGb": "10",
                "diskType": "projects/reviewed-project/zones/us-central1-a/diskTypes/pd-standard"
            }}],
            "networkInterfaces": [{"subnetwork": "projects/reviewed-project/regions/us-central1/subnetworks/internal", "stackType": "IPV4_ONLY"}],
            "serviceAccounts": [],
            "canIpForward": false,
            "metadata": {"items": [
                {"key": "block-project-ssh-keys", "value": "TRUE"},
                {"key": "tix-units", "value": "1"},
                {"key": "tix-create-token", "value": "test-create"}
            ]},
            "scheduling": {"terminationTime": expiry, "instanceTerminationAction": "DELETE"}
        });
        assert!(scope.disposable_body(&body, now).is_some());
        let mut with_disk_labels = body.clone();
        with_disk_labels["disks"][0]["initializeParams"]["labels"] = json!({
            "tix-managed": "true",
            "tix-fence": "smoke"
        });
        assert!(scope.disposable_body(&with_disk_labels, now).is_some());
        for bad_labels in [
            json!({"tix-managed": "false", "tix-fence": "smoke"}),
            json!({"tix-managed": "true", "tix-fence": "other"}),
            json!({"tix-managed": "true", "tix-fence": "smoke", "extra": "x"}),
            json!({"tix-managed": "true"}),
        ] {
            let mut rejected = body.clone();
            rejected["disks"][0]["initializeParams"]["labels"] = bad_labels;
            assert!(scope.disposable_body(&rejected, now).is_none());
        }
        for (pointer, replacement) in [
            ("/canIpForward", json!(true)),
            ("/metadata/items/0/value", json!("FALSE")),
            ("/metadata/items/1/value", json!("2")),
            ("/metadata/items/2/value", json!("")),
            ("/metadata/items/2/key", json!("tix-units")),
            ("/metadata/items", json!([])),
            (
                "/machineType",
                json!("zones/us-central1-a/machineTypes/e2-standard-2"),
            ),
            (
                "/disks/0/initializeParams/sourceImage",
                json!("projects/other/global/images/debian-12"),
            ),
            ("/disks/0/initializeParams/diskType", json!("pd-ssd")),
            ("/disks/0/initializeParams/diskSizeGb", json!("11")),
            ("/disks", json!([body["disks"][0], body["disks"][0]])),
            (
                "/networkInterfaces/0",
                json!({"accessConfigs": [{"type": "ONE_TO_ONE_NAT"}]}),
            ),
            ("/serviceAccounts", json!([{"email": "default"}])),
            ("/scheduling/instanceTerminationAction", json!("STOP")),
            (
                "/scheduling/terminationTime",
                json!(super::super::format_utc_timestamp_ms(now + 300_001).unwrap()),
            ),
            (
                "/scheduling/terminationTime",
                json!(super::super::format_utc_timestamp_ms(now).unwrap()),
            ),
        ] {
            let mut rejected = body.clone();
            *rejected.pointer_mut(pointer).unwrap() = replacement;
            assert!(scope.disposable_body(&rejected, now).is_none(), "{pointer}");
        }
    }

    fn disposable_fixture() -> GcloudTransport {
        GcloudTransport::disposable_test("reviewed-project", "us-central1-a", "owner@example.com")
            .unwrap()
    }
}
