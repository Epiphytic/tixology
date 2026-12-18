use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use serde::{Serialize, de::DeserializeOwned};
use tixology_agent_host::{
    Checkpoint, Signed,
    placement::{ClaimOutcome, ClaimRequest, LiveView},
    sign_checkpoint,
};
use tixology_agent_pool::{
    Anchor, Broker, DurableAuthority, Error, Pool, Result,
    migration::{
        Owner, OwnershipAnchor, OwnershipAuthority, SignedTransfer, Slot, SlotPin, Transfer,
    },
};
use tixology_identity::managed_authority::sign_request;

use crate::common::{Fixture, NOW, key};

pub const INVENTORY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const TASK: &str = "canary";
pub const CHILD: &str = "TIX_POOL_MIGRATION_CRASH_ROOT";
pub const OWNER_ANCHOR: &str = "scheduler-anchors/slot-4.json";
pub const LAUNCH_LOCK: &str = "slot-4/launch.lock";
pub const BARRIER: &str = "slot-4/managed-owner.json";

pub struct Files {
    path: PathBuf,
    pub fail_before: bool,
    pub fail_after: bool,
}

impl Files {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            fail_before: false,
            fail_after: false,
        }
    }
}

impl DurableAuthority for Files {
    fn anchor(&mut self) -> Result<Option<Anchor>> {
        Ok(self.path.exists().then(|| read(&self.path)))
    }
    fn sign_checkpoint(&mut self, checkpoint: Checkpoint) -> Result<Signed<Checkpoint>> {
        sign_checkpoint(&key(1), checkpoint).map_err(|_| Error::Signature)
    }
    fn advance_anchor(&mut self, previous: Option<&Anchor>, next: &Anchor) -> Result<()> {
        if DurableAuthority::anchor(self)?.as_ref() != previous {
            return Err(Error::Integrity);
        }
        write(&self.path, next);
        Ok(())
    }
}

impl OwnershipAuthority for Files {
    fn anchor(&mut self, _: &SlotPin) -> Result<OwnershipAnchor> {
        if !self.path.exists() {
            return Err(Error::Integrity);
        }
        Ok(read(&self.path))
    }
    fn advance(
        &mut self,
        _: &SlotPin,
        previous: &OwnershipAnchor,
        next: &OwnershipAnchor,
    ) -> Result<()> {
        if &read::<OwnershipAnchor>(&self.path) != previous {
            return Err(Error::Integrity);
        }
        if self.fail_before {
            return Err(Error::Storage);
        }
        write(&self.path, next);
        if self.fail_after {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

pub fn read<T: DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub fn write(path: &Path, value: &impl Serialize) {
    let mut file = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(path.parent().unwrap())
        .unwrap();
    file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    file.as_file().sync_all().unwrap();
    file.persist(path).unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn layout(root: &Path) {
    for dir in ["slot-4", "scheduler-anchors", "pool"] {
        directory(&root.join(dir));
    }
    for path in ["guardian.lock", "slot-4/launch.lock"] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(path))
            .unwrap();
    }
    write(
        &root.join("scheduler-anchors/slot-4.json"),
        &OwnershipAnchor::genesis(),
    );
}

pub fn fixture() -> (MutexGuard<'static, ()>, Fixture) {
    // A fork for one test can inherit another test's flock until exec.
    // Serialize fixture lifetimes, including subprocess creation.
    static FIXTURES: Mutex<()> = Mutex::new(());
    let serial = FIXTURES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut fixture = Fixture::new();
    fixture.policy.max_slots = 1;
    for model in fixture.policy.models.values_mut() {
        model.max_active = 1;
    }
    (serial, fixture)
}

pub fn pin(fixture: &Fixture) -> SlotPin {
    SlotPin {
        project: fixture.policy.project.clone(),
        host: fixture.policy.host.clone(),
        slot: 4,
        generation: 3,
        operator: fixture.policy.operator.clone(),
    }
}

pub fn signed(
    slot: &SlotPin,
    pool: &Pool<Files>,
    previous: OwnershipAnchor,
    owner: Owner,
    now: u64,
) -> SignedTransfer {
    let value = Transfer {
        pin: slot.clone(),
        epoch: previous.epoch + 1,
        previous,
        target: owner,
        inventory_digest: INVENTORY.into(),
        pool: pool.migration_target().unwrap(),
        issued_at: now,
        expires_at: now + 5_000,
    };
    let authorization = sign_request(&key(1), value.request().unwrap()).unwrap();
    SignedTransfer {
        value,
        authorization,
    }
}

pub fn setup(fixture: &Fixture) -> (PathBuf, SlotPin, Slot, Files, Pool<Files>) {
    let root = tempfile::Builder::new()
        .prefix(".slot-canary-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture.root.path())
        .unwrap()
        .keep()
        .canonicalize()
        .unwrap();
    layout(&root);
    let pin = pin(fixture);
    let slot = Slot::open(&root, pin.clone()).unwrap();
    let ownership = Files::new(root.join("scheduler-anchors/slot-4.json"));
    let pool = Pool::create_for_slot(
        &root.join("pool"),
        fixture.policy.clone(),
        fixture.registry(),
        Files::new(root.join("pool-anchor")),
        NOW,
        &pin,
    )
    .unwrap();
    (root, pin, slot, ownership, pool)
}

pub struct NoBroker;
impl Broker for NoBroker {
    fn live(&mut self, _: &str) -> LiveView {
        panic!("unowned slot touched broker")
    }
    fn claim(&mut self, _: &ClaimRequest) -> ClaimOutcome {
        panic!("unowned slot dispatched")
    }
}
