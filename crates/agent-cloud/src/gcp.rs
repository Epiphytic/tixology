//! Compute Engine adapter for a reviewed project, zone, image and subnetwork.

pub mod http;
pub mod metering;

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_agent_provider::Fence;

use crate::{
    Change, CloudApi, Create, Definition, Evidence, Identity, Instance, InvalidDefinition, Lookup,
    LookupKey, LookupMode, MAX_LIFETIME_MS, Placement, Snapshot, identifier,
};

/// Requests are relative to the Compute Engine v1 project endpoint. Implementations
/// must pin the project and honor the deadline on connection and response I/O.
pub trait ComputeTransport {
    fn project(&self) -> &str;
    fn get(&mut self, path: &str, deadline: Instant) -> Option<Value>;
    fn insert(&mut self, path: &str, body: &Value, deadline: Instant) -> Option<Value>;

    /// Delete only with an atomic immutable-ID precondition and idempotent requestId.
    /// Unsupported transports leave cleanup to the verified termination schedule.
    fn delete_if_id(
        &mut self,
        _path: &str,
        _expected_id: &str,
        _deadline: Instant,
    ) -> Option<Value> {
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub enum CleanupVerification {
    ScheduledDeleteVerified {
        instance_id: String,
        termination_time: String,
        boot_disk_auto_delete: bool,
        all_disks_auto_delete: bool,
    },
}

pub struct Compute<T> {
    definition: Definition,
    digest: [u8; 32],
    image_name: String,
    public_debian_image: bool,
    zone: String,
    subnetwork: String,
    termination: String,
    last_insert_id: Option<String>,
    transport: T,
}

impl<T: ComputeTransport> Compute<T> {
    /// The approved capability set binds the zone, subnetwork and image name.
    /// The gcp-debian-cloud capability selects a versioned public Debian image.
    /// Keep private image names protected against replacement by project IAM.
    /// Compute Engine reports the immutable source ID on the resulting boot disk.
    pub fn new(
        definition: Definition,
        zone: &str,
        subnetwork: &str,
        transport: T,
    ) -> Result<Self, InvalidDefinition> {
        let digest = definition.digest()?;
        let mut images = definition
            .capabilities
            .iter()
            .filter_map(|cap| cap.strip_prefix("gcp-image-"));
        let image_name = images
            .next()
            .filter(|name| resource_name(name))
            .ok_or(InvalidDefinition)?;
        if images.next().is_some()
            || definition.provider != "gcp"
            || definition.resize
            || !resource_name(&definition.account)
            || definition.account != transport.project()
            || !native_id(&definition.image)
            || !resource_name(&definition.region)
            || !resource_name(zone)
            || zone.rsplit_once('-').is_none_or(|(region, letter)| {
                region != definition.region
                    || letter.len() != 1
                    || !letter.as_bytes()[0].is_ascii_lowercase()
            })
            || !resource_name(subnetwork)
            || !pinned_capability(&definition, "gcp-zone-", zone)
            || !pinned_capability(&definition, "gcp-subnetwork-", subnetwork)
            || !definition.machines.values().all(|name| resource_name(name))
        {
            return Err(InvalidDefinition);
        }
        let termination =
            format_utc_timestamp_ms(definition.instance_expiry_ms).ok_or(InvalidDefinition)?;
        Ok(Self {
            image_name: image_name.into(),
            public_debian_image: definition.capabilities.contains("gcp-debian-cloud"),
            definition,
            digest,
            zone: zone.into(),
            subnetwork: subnetwork.into(),
            termination,
            transport,
            last_insert_id: None,
        })
    }

    fn owns(&self, owner: &Fence) -> bool {
        owner.provider == self.definition.provider
            && owner.definition == self.digest
            && self.transport.project() == self.definition.account
    }

    fn placement(&self, units: u32) -> Option<Placement> {
        Some(Placement {
            account: self.definition.account.clone(),
            image: self.definition.image.clone(),
            region: self.definition.region.clone(),
            machine: self.definition.machines.get(&units)?.clone(),
            units,
            expires_at_ms: self.definition.instance_expiry_ms,
        })
    }

    fn zonal(&self, path: &str) -> String {
        format!("zones/{}/{path}", self.zone)
    }

    fn project_path(&self, path: &str) -> String {
        format!("projects/{}/{path}", self.definition.account)
    }

    fn link_matches(&self, value: &Value, path: &str) -> bool {
        link_matches(value, &self.project_path(path))
    }

    fn image_project_path(&self, path: &str) -> String {
        if self.public_debian_image {
            format!("projects/debian-cloud/{path}")
        } else {
            self.project_path(path)
        }
    }

    fn disk_type(&self) -> String {
        self.zonal("diskTypes/pd-standard")
    }

    fn subnet_path(&self) -> String {
        format!(
            "regions/{}/subnetworks/{}",
            self.definition.region, self.subnetwork
        )
    }

    fn insert_body(&mut self, request: &Create, name: &str, deadline: Instant) -> Option<Value> {
        let image_path = format!("global/images/{}", self.image_name);
        let read_path = if self.public_debian_image {
            format!("public/debian-cloud/{image_path}")
        } else {
            image_path.clone()
        };
        let image_source = self.image_project_path(&image_path);
        let image = self.transport.get(&read_path, deadline)?;
        let disk_size = image["diskSizeGb"].as_str()?.parse::<u32>().ok()?;
        if image["id"] != self.definition.image
            || image["status"] != "READY"
            || !link_matches(&image["selfLink"], &image_source)
            || !(1..=100).contains(&disk_size)
        {
            return None;
        }
        Some(json!({
            "name": name,
            "machineType": self.project_path(&self.zonal(&format!("machineTypes/{}", request.placement.machine))),
            "labels": {"tix-managed": "true", "tix-fence": &name[4..]},
            "metadata": {"items": [
                {"key": "tix-create-token", "value": request.token},
                {"key": "tix-units", "value": request.placement.units.to_string()},
                {"key": "block-project-ssh-keys", "value": "TRUE"}
            ]},
            "disks": [{
                "autoDelete": true,
                "boot": true,
                "initializeParams": {
                    "sourceImage": image_source,
                    "diskType": self.project_path(&self.disk_type()),
                    "diskSizeGb": disk_size.max(10).to_string(),
                    "labels": {"tix-managed": "true", "tix-fence": &name[4..]}
                }
            }],
            "networkInterfaces": [{"subnetwork": self.project_path(&self.subnet_path()), "stackType": "IPV4_ONLY"}],
            "serviceAccounts": [],
            "canIpForward": false,
            "scheduling": {"terminationTime": self.termination, "instanceTerminationAction": "DELETE"}
        }))
    }

    /// The immutable ID from the last matching insert acknowledgement.
    /// This does not establish instance configuration or cleanup.
    pub fn last_insert_id(&self) -> Option<&str> {
        self.last_insert_id.as_deref()
    }

    pub fn verify_cleanup_schedule(
        &mut self,
        owner: &Fence,
        expected_id: &str,
        deadline: Instant,
    ) -> Option<CleanupVerification> {
        if !self.owns(owner) || !native_id(expected_id) || Instant::now() >= deadline {
            return None;
        }
        let name = instance_name(owner)?;
        let path = self.zonal(&format!("instances/{name}"));
        let vm = self.transport.get(&path, deadline)?;
        let schedule = &vm["scheduling"];
        let expiry = schedule["terminationTime"].as_str()?;
        let disks = vm["disks"].as_array()?;
        (vm["id"] == expected_id
            && schedule["instanceTerminationAction"] == "DELETE"
            && timestamp_matches(expiry, self.definition.instance_expiry_ms)
            && self.termination_timestamp_matches(&vm)
            && disks.iter().filter(|disk| disk["boot"] == true).count() == 1
            && disks.iter().all(|disk| disk["autoDelete"] == true)
            && Instant::now() < deadline)
            .then(|| CleanupVerification::ScheduledDeleteVerified {
                instance_id: expected_id.into(),
                termination_time: self.termination.clone(),
                boot_disk_auto_delete: true,
                all_disks_auto_delete: true,
            })
    }

    fn termination_timestamp_matches(&self, vm: &Value) -> bool {
        vm.pointer("/resourceStatus/scheduling/terminationTimestamp")
            .is_none_or(|time| {
                time.as_str()
                    .is_some_and(|time| timestamp_matches(time, self.definition.instance_expiry_ms))
            })
    }

    fn instance(&mut self, owner: &Fence, name: &str, deadline: Instant) -> Option<Instance> {
        let path = self.zonal(&format!("instances/{name}"));
        let vm = self.transport.get(&path, deadline)?;
        let id = vm["id"].as_str().filter(|id| native_id(id))?;
        let labels = &vm["labels"];
        let schedule = &vm["scheduling"];
        let expiry = schedule["terminationTime"].as_str()?;
        if vm["status"] != "RUNNING"
            || vm["name"] != name
            || !self.link_matches(&vm["selfLink"], &path)
            || !self.link_matches(&vm["zone"], &format!("zones/{}", self.zone))
            || labels["tix-managed"] != "true"
            || labels["tix-fence"] != name[4..]
            || schedule["instanceTerminationAction"] != "DELETE"
            || !timestamp_matches(expiry, self.definition.instance_expiry_ms)
            || !self.termination_timestamp_matches(&vm)
            || !empty_array(&vm["serviceAccounts"])
            || !empty_array(&vm["guestAccelerators"])
            || !empty_array(&vm["tags"]["items"])
            || !matches!(&vm["canIpForward"], Value::Null | Value::Bool(false))
        {
            return None;
        }
        let [nic] = vm["networkInterfaces"].as_array()?.as_slice() else {
            return None;
        };
        let [disk] = vm["disks"].as_array()?.as_slice() else {
            return None;
        };
        if !self.link_matches(&nic["subnetwork"], &self.subnet_path())
            || !empty_array(&nic["accessConfigs"])
            || !empty_array(&nic["ipv6AccessConfigs"])
            || !empty_array(&nic["aliasIpRanges"])
            || nic
                .get("stackType")
                .is_some_and(|stack| stack != "IPV4_ONLY")
            || nic.get("ipv6Address").is_some()
            || disk["boot"] != true
            || disk["autoDelete"] != true
        {
            return None;
        }
        let metadata = vm["metadata"]["items"].as_array()?;
        if metadata.len() != 3 || metadata_value(metadata, "block-project-ssh-keys") != Some("TRUE")
        {
            return None;
        }
        let units = metadata_value(metadata, "tix-units")?.parse().ok()?;
        let token =
            metadata_value(metadata, "tix-create-token").filter(|token| identifier(token))?;
        let placement = self.placement(units)?;
        if !self.link_matches(
            &vm["machineType"],
            &self.zonal(&format!("machineTypes/{}", placement.machine)),
        ) {
            return None;
        }

        let source = disk["source"].as_str()?;
        let disk_name = source.rsplit_once('/')?.1;
        let disk_path = self.zonal(&format!("disks/{disk_name}"));
        if !resource_name(disk_name) || !self.link_matches(&disk["source"], &disk_path) {
            return None;
        }
        let boot = self.transport.get(&disk_path, deadline)?;
        let image_path = format!("global/images/{}", self.image_name);
        if !self.link_matches(&boot["selfLink"], &disk_path)
            || !link_matches(&boot["sourceImage"], &self.image_project_path(&image_path))
            || !self.link_matches(&boot["type"], &self.disk_type())
            || !boot["sizeGb"]
                .as_str()
                .and_then(|size| size.parse::<u32>().ok())
                .is_some_and(|size| (10..=100).contains(&size))
            || boot["sourceImageId"] != self.definition.image
        {
            return None;
        }

        Some(Instance {
            identity: Identity {
                fence: owner.clone(),
                create_token: token.into(),
                id: id.into(),
            },
            placement,
            // A stopped VM is not evidence that its host was drained.
            drained: false,
        })
    }

    fn operation_matches(&self, operation: &Value, name: &str, id: &str, action: &str) -> bool {
        operation["status"] == "DONE" && self.operation_targets(operation, name, id, action)
    }

    fn operation_targets(&self, operation: &Value, name: &str, id: &str, action: &str) -> bool {
        operation["operationType"] == action
            && operation["targetId"] == id
            && operation.get("error").is_none()
            && operation.get("httpErrorStatusCode").is_none()
            && operation.get("httpErrorMessage").is_none()
            && self.link_matches(&operation["zone"], &format!("zones/{}", self.zone))
            && self.link_matches(
                &operation["targetLink"],
                &self.zonal(&format!("instances/{name}")),
            )
    }

    fn operations(&mut self, field: &str, value: &str, deadline: Instant) -> Option<Value> {
        self.transport.get(
            &self.zonal(&format!("operations?filter={field}%20%3D%20{value}")),
            deadline,
        )
    }

    fn settled_create(
        &mut self,
        lookup: &Lookup,
        name: &str,
        uuid: &str,
        inserted: Option<&Value>,
        deadline: Instant,
    ) -> Option<Snapshot> {
        if let Some(instance) = self.instance(&lookup.owner, name, deadline) {
            if instance.identity.create_token != lookup.operation {
                return None;
            }
            let matches = |this: &Self, op: &Value| {
                op["clientOperationId"] == uuid
                    && this.operation_matches(op, name, &instance.identity.id, "insert")
            };
            if !inserted.is_some_and(|op| matches(self, op)) {
                let operations = self.operations("clientOperationId", uuid, deadline)?;
                if !operations["items"]
                    .as_array()?
                    .iter()
                    .any(|op| matches(self, op))
                {
                    return None;
                }
            }
            return snapshot(lookup, Evidence::Applied(Box::new(instance)), deadline);
        }

        if now_ms()? < self.definition.instance_expiry_ms {
            return None;
        }
        let operations = self.operations("clientOperationId", uuid, deadline)?;
        let mut matching = operations["items"].as_array()?.iter().filter_map(|op| {
            let id = op["targetId"].as_str().filter(|id| native_id(id))?;
            (op["clientOperationId"] == uuid && self.operation_matches(op, name, id, "insert"))
                .then_some(id)
        });
        let id = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        self.settled_delete(lookup, name, id, deadline)
    }

    fn settled_delete(
        &mut self,
        lookup: &Lookup,
        name: &str,
        id: &str,
        deadline: Instant,
    ) -> Option<Snapshot> {
        if now_ms()? < self.definition.instance_expiry_ms || Instant::now() >= deadline {
            return None;
        }
        let operations = self.operations("targetId", id, deadline)?;
        operations["items"]
            .as_array()?
            .iter()
            .any(|op| {
                self.operation_matches(op, name, id, "delete")
                    || self.operation_matches(op, name, id, "compute.instances.deferredDelete")
            })
            .then(|| snapshot(lookup, Evidence::Absent, deadline))?
    }
}

impl<T: ComputeTransport> CloudApi for Compute<T> {
    fn create(&mut self, request: &Create, deadline: Instant) -> Option<Snapshot> {
        self.last_insert_id = None;
        if !self.owns(&request.owner)
            || !identifier(&request.token)
            || self.placement(request.placement.units).as_ref() != Some(&request.placement)
        {
            return None;
        }
        let name = instance_name(&request.owner)?;
        let uuid = request_id(&name, &request.token);
        let body = self.insert_body(request, &name, deadline)?;
        let now = now_ms()?;
        let remaining = self.definition.instance_expiry_ms.checked_sub(now)?;
        if Instant::now() >= deadline
            || now >= self.definition.provision_until_ms
            || !(30_000..=MAX_LIFETIME_MS).contains(&remaining)
        {
            return None;
        }
        let path = self.zonal(&format!("instances?requestId={uuid}"));
        let inserted = self.transport.insert(&path, &body, deadline);
        self.last_insert_id = inserted.as_ref().and_then(|operation| {
            let id = operation["targetId"].as_str().filter(|id| native_id(id))?;
            (operation["clientOperationId"] == uuid
                && matches!(
                    operation["status"].as_str(),
                    Some("PENDING" | "RUNNING" | "DONE")
                )
                && self.operation_targets(operation, &name, id, "insert"))
            .then(|| id.to_owned())
        });
        let lookup = Lookup {
            account: self.definition.account.clone(),
            region: self.definition.region.clone(),
            owner: request.owner.clone(),
            key: LookupKey::CreateToken(request.token.clone()),
            mode: LookupMode::Settle,
            operation: request.token.clone(),
        };
        self.settled_create(&lookup, &name, &uuid, inserted.as_ref(), deadline)
    }

    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Snapshot> {
        if !self.owns(&request.owner)
            || request.account != self.definition.account
            || request.region != self.definition.region
            || !identifier(&request.operation)
            || Instant::now() >= deadline
        {
            return None;
        }
        let name = instance_name(&request.owner)?;
        match (&request.key, request.mode) {
            (LookupKey::CreateToken(token), LookupMode::Settle) if token == &request.operation => {
                self.settled_create(request, &name, &request_id(&name, token), None, deadline)
            }
            (LookupKey::Instance(id), LookupMode::Current) if native_id(id) => {
                if let Some(instance) = self.instance(&request.owner, &name, deadline)
                    && &instance.identity.id == id
                {
                    return snapshot(request, Evidence::Instance(Box::new(instance)), deadline);
                }
                self.settled_delete(request, &name, id, deadline)
            }
            (LookupKey::Instance(id), LookupMode::Settle) if native_id(id) => {
                self.settled_delete(request, &name, id, deadline)
            }
            _ => None,
        }
    }

    fn resize(&mut self, _: &Change, _: &Placement, _: Instant) -> Option<Snapshot> {
        None
    }

    fn delete(&mut self, request: &Change, deadline: Instant) -> Option<Snapshot> {
        let expected = &request.expected;
        let owner = &expected.identity.fence;
        let id = &expected.identity.id;
        if !self.owns(owner)
            || !identifier(&request.token)
            || !native_id(id)
            || self.placement(expected.placement.units).as_ref() != Some(&expected.placement)
            || Instant::now() >= deadline
        {
            return None;
        }
        let name = instance_name(owner)?;
        let live = self.instance(owner, &name, deadline)?;
        if live.identity != expected.identity
            || live.placement != expected.placement
            || Instant::now() >= deadline
        {
            return None;
        }
        let uuid = request_id(&name, &request.token);
        let path = self.zonal(&format!("instances/{name}?requestId={uuid}"));
        let operation = self.transport.delete_if_id(&path, id, deadline)?;
        if operation["clientOperationId"] != uuid
            || !self.operation_matches(&operation, &name, id, "delete")
        {
            return None;
        }
        let lookup = Lookup {
            account: expected.placement.account.clone(),
            region: expected.placement.region.clone(),
            owner: owner.clone(),
            key: LookupKey::Instance(id.clone()),
            mode: LookupMode::Settle,
            operation: request.token.clone(),
        };
        snapshot(&lookup, Evidence::Absent, deadline)
    }
}

fn snapshot(lookup: &Lookup, evidence: Evidence, deadline: Instant) -> Option<Snapshot> {
    (Instant::now() < deadline).then(|| Snapshot {
        lookup: lookup.clone(),
        evidence,
    })
}

fn link_matches(value: &Value, expected: &str) -> bool {
    let Some(actual) = value.as_str() else {
        return false;
    };
    [
        "https://compute.googleapis.com/compute/v1/",
        "https://www.googleapis.com/compute/v1/",
    ]
    .iter()
    .any(|prefix| actual.strip_prefix(prefix) == Some(expected))
}

fn resource_name(value: &str) -> bool {
    value.len() <= 63
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn native_id(value: &str) -> bool {
    !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

fn empty_array(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

fn metadata_value<'a>(items: &'a [Value], key: &str) -> Option<&'a str> {
    let mut values = items.iter().filter(|item| item["key"] == key);
    let result = values.next()?["value"].as_str()?;
    values.next().is_none().then_some(result)
}

pub fn instance_name(owner: &Fence) -> Option<String> {
    let mut hash = Sha256::new();
    hash.update(b"tixology/gce/instance/v1\0");
    hash.update(serde_json::to_vec(owner).ok()?);
    Some(format!("tix-{}", &format!("{:x}", hash.finalize())[..59]))
}

pub fn request_id(name: &str, token: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"tixology/gce/request/v1\0");
    hash.update(name);
    hash.update(token);
    let mut bytes = hash.finalize();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

pub fn format_utc_timestamp_ms(milliseconds: u64) -> Option<String> {
    let seconds: libc::time_t = (milliseconds / 1000).try_into().ok()?;
    let mut result = std::mem::MaybeUninit::<libc::tm>::uninit();
    // gmtime_r writes the complete UTC calendar representation on success.
    let calendar = unsafe {
        if libc::gmtime_r(&seconds, result.as_mut_ptr()).is_null() {
            return None;
        }
        result.assume_init()
    };
    let year = calendar.tm_year.checked_add(1900)?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        calendar.tm_mon + 1,
        calendar.tm_mday,
        calendar.tm_hour,
        calendar.tm_min,
        calendar.tm_sec,
        milliseconds % 1000
    ))
}

/// Parse UTC calendar timestamps and nonnegative Unix epoch seconds to milliseconds.
pub fn parse_utc_timestamp_ms(value: &str) -> Option<u64> {
    if let Some((negative, milliseconds)) = metering::scaled_decimal(value, 3, false) {
        return (!negative).then_some(milliseconds);
    }

    let (local, offset) = if let Some(local) = value.strip_suffix('Z') {
        (local, 0)
    } else if let Some(local) = value.strip_suffix(" UTC") {
        (local, 0)
    } else {
        timestamp_offset(value)?
    };
    let (seconds, fraction) = local.split_at_checked(19)?;
    let fraction = if fraction.is_empty() {
        None
    } else {
        Some(fraction.strip_prefix('.')?)
    };
    let millis = fraction_ms(fraction)?;
    let mut calendar: libc::tm = unsafe { std::mem::zeroed() };
    calendar.tm_year = i32::try_from(decimal_field(seconds, 0..4)?).ok()? - 1900;
    calendar.tm_mon = i32::try_from(decimal_field(seconds, 5..7)?).ok()? - 1;
    calendar.tm_mday = decimal_field(seconds, 8..10)?.try_into().ok()?;
    calendar.tm_hour = decimal_field(seconds, 11..13)?.try_into().ok()?;
    calendar.tm_min = decimal_field(seconds, 14..16)?.try_into().ok()?;
    calendar.tm_sec = decimal_field(seconds, 17..19)?.try_into().ok()?;
    // Round-trip the calendar fields because timegm normalizes invalid dates.
    let epoch: u64 = unsafe { libc::timegm(&mut calendar) }.try_into().ok()?;
    let epoch = epoch.checked_mul(1000)?.checked_add(millis)?;
    let canonical = format_utc_timestamp_ms(epoch)?;
    let normalized = seconds.replace(' ', "T");
    if canonical.get(..19)? != normalized {
        return None;
    }
    epoch.checked_add_signed(-offset)
}

fn decimal_field(value: &str, range: std::ops::Range<usize>) -> Option<u32> {
    let field = value.get(range)?;
    field
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then_some(())?;
    field.parse().ok()
}

fn fraction_ms(fraction: Option<&str>) -> Option<u64> {
    let Some(fraction) = fraction else {
        return Some(0);
    };
    if fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(
        fraction
            .bytes()
            .chain(std::iter::repeat(b'0'))
            .take(3)
            .fold(0, |value, digit| value * 10 + u64::from(digit - b'0')),
    )
}

fn timestamp_matches(actual: &str, expected_ms: u64) -> bool {
    let (local, offset_ms) = if let Some(local) = actual.strip_suffix('Z') {
        (local, 0)
    } else if let Some((local, offset_ms)) = timestamp_offset(actual) {
        (local, offset_ms)
    } else {
        return false;
    };
    let Some(expected) = expected_ms
        .checked_add_signed(offset_ms)
        .and_then(format_utc_timestamp_ms)
    else {
        return false;
    };
    let Some(expected) = expected.strip_suffix('Z') else {
        return false;
    };
    fn normalized(value: &str) -> Option<(&str, &str)> {
        match value.split_once('.') {
            Some((seconds, fraction))
                if !fraction.is_empty() && fraction.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Some((seconds, fraction.trim_end_matches('0')))
            }
            Some(_) => None,
            None => Some((value, "")),
        }
    }
    normalized(local).is_some_and(|local| Some(local) == normalized(expected))
}

fn timestamp_offset(actual: &str) -> Option<(&str, i64)> {
    if let Some((local, offset)) = actual.split_at_checked(actual.len().checked_sub(6)?) {
        let bytes = offset.as_bytes();
        if matches!(bytes[0], b'+' | b'-') && bytes[3] == b':' {
            let sign = if bytes[0] == b'+' { 1 } else { -1 };
            if ![bytes[1], bytes[2], bytes[4], bytes[5]]
                .iter()
                .all(u8::is_ascii_digit)
            {
                return None;
            }
            let hours: i64 = offset[1..3].parse().ok()?;
            let minutes: i64 = offset[4..6].parse().ok()?;
            return (hours < 24 && minutes < 60)
                .then_some((local, sign * (hours * 60 + minutes) * 60_000));
        }
    }
    let (local, offset) = actual.split_at_checked(actual.len().checked_sub(3)?)?;
    let bytes = offset.as_bytes();
    let sign = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    if !bytes[1].is_ascii_digit() || !bytes[2].is_ascii_digit() {
        return None;
    }
    let hours: i64 = offset[1..3].parse().ok()?;
    (hours < 24).then_some((local, sign * hours * 3_600_000))
}

fn pinned_capability(definition: &Definition, prefix: &str, approved: &str) -> bool {
    definition
        .capabilities
        .iter()
        .filter_map(|cap| cap.strip_prefix(prefix))
        .eq([approved])
}
