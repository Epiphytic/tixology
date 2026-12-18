use super::*;

pub(super) const NOW: u64 = 1_000;

pub(super) fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(super) struct Fixture {
    pub root: tempfile::TempDir,
    pub db: PathBuf,
    pub definition: Definition,
}

impl Fixture {
    pub fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
            .unwrap();
        let image = root.path().join("image");
        fs::write(&image, b"reviewed image").unwrap();
        fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).unwrap();
        let exports = root.path().join("exports");
        fs::create_dir(&exports).unwrap();
        fs::set_permissions(&exports, fs::Permissions::from_mode(0o700)).unwrap();
        let export = exports.join("input");
        fs::write(&export, b"explicit fixture export").unwrap();
        fs::set_permissions(&export, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(root.path().join("private"), b"operator-private").unwrap();
        let db = root.path().join("ledger.sqlite");
        Self {
            root,
            db,
            definition: Definition {
                provider: "local-vm".into(),
                host: "permanent-host".into(),
                image,
                image_sha256: hash(b"reviewed image"),
                export_root: Some(exports),
                mounts: vec![],
                network: Network::default(),
                disk_mib: 512,
                memory_mib: 512,
                vcpus: 1,
                capabilities: BTreeSet::from(["linux".into()]),
                cost: 1,
                max_cost: 2,
                max_concurrency: 2,
                provision_until_ms: 2_000,
                guest_expiry_ms: 4_000,
            },
        }
    }

    pub fn policy(&self, definition: &Definition) -> Policy {
        Policy {
            project: "project".into(),
            operator: public_key(&key(1)).unwrap(),
            generation: 1,
            providers: [(definition.provider.clone(), definition.provider().unwrap())].into(),
            statics: vec![],
        }
    }

    pub fn ledger(&self, policy: &Policy) -> Ledger {
        Ledger::create(&self.db, policy).unwrap()
    }
}

pub(super) fn key(n: u64) -> String {
    format!("{n:064x}")
}

pub(super) fn auth(
    policy: &Policy,
    shortage: &str,
    nonce: &str,
    action: Action,
    now: u64,
) -> Authorization {
    let intent = Intent {
        provider: "local-vm".into(),
        shortage: shortage.into(),
        nonce: nonce.into(),
        issued_at: now,
        expires_at: now + 1000,
        action,
    };
    let grant = sign_grant(
        &key(1),
        Grant {
            issuer: policy.operator.clone(),
            recipient: public_key(&key(2)).unwrap(),
            scope: intent.scope(&policy.project, policy.generation),
            permissions: [Permission::Provision].into(),
            issued_at: 1,
            expires_at: 6_000,
            parent: None,
        },
    )
    .unwrap();
    let signed = sign_request(&key(2), intent.request(&grant).unwrap()).unwrap();
    Authorization {
        intent,
        grant,
        signed,
    }
}

pub(super) fn demand(shortage: &str) -> Demand {
    Demand {
        shortage: shortage.into(),
        capabilities: ["linux".into()].into(),
        units: 1,
        host_key: public_key(&key(4)).unwrap(),
    }
}

#[derive(Clone)]
pub(super) struct Sim {
    pub guests: BTreeMap<String, Guest>,
    pub overlays: BTreeSet<String>,
    pub boots: usize,
    pub disposals: Vec<String>,
    pub lost_boot: bool,
    pub synchronous_dispose: bool,
    pub wake_before_disposal: bool,
    pub ready: bool,
    pub images: Vec<Vec<u8>>,
    pub mounts: Vec<(String, Vec<u8>)>,
    pub tombstones: BTreeMap<String, Identity>,
}

impl Default for Sim {
    fn default() -> Self {
        Self {
            guests: BTreeMap::new(),
            overlays: BTreeSet::new(),
            boots: 0,
            disposals: vec![],
            lost_boot: false,
            synchronous_dispose: false,
            wake_before_disposal: false,
            ready: true,
            images: vec![],
            mounts: vec![],
            tombstones: BTreeMap::new(),
        }
    }
}

impl Sim {
    pub fn reboot(previous: Self) -> Self {
        Self {
            lost_boot: false,
            ..previous
        }
    }

    pub fn finish_disposal(&mut self, guest: &Guest) {
        assert!(self.overlays.remove(&guest.identity.overlay));
        self.tombstones
            .insert(guest.identity.id.clone(), guest.identity.clone());
    }
}

fn contents(file: &fs::File) -> Vec<u8> {
    assert!(file.write_at(b"must not be writable", 0).is_err());
    let mut bytes = vec![0; file.metadata().unwrap().len() as usize];
    file.read_exact_at(&mut bytes, 0).unwrap();
    bytes
}

impl Hypervisor for Sim {
    fn create(&mut self, boot: &Boot<'_>, deadline: Instant) -> Option<Observation> {
        assert!(deadline > Instant::now());
        assert!(self.overlays.insert(boot.overlay.clone()));
        assert_eq!(boot.owner.host_key, public_key(&key(4)).unwrap());
        self.images.push(contents(boot.image));
        for mount in &boot.mounts {
            self.mounts
                .push((mount.guest_path.clone(), contents(mount.contents)));
        }
        self.boots += 1;
        let guest = Guest {
            identity: Identity {
                host: boot.host.into(),
                owner: boot.owner.clone(),
                id: format!("guest-{}", self.boots),
                create_token: boot.token.into(),
                overlay: boot.overlay.clone(),
            },
            isolation: boot.isolation.clone(),
            boot_ready: self.ready,
            drained: false,
        };
        self.guests.insert(guest.identity.id.clone(), guest.clone());
        (!self.lost_boot).then(|| Observation {
            lookup: Lookup {
                host: boot.host.into(),
                owner: boot.owner.clone(),
                key: Key::CreateToken(boot.token.into()),
                operation: boot.token.into(),
                query: Query::Settle,
            },
            evidence: Evidence::Guest(Box::new(guest)),
        })
    }

    fn lookup(&mut self, lookup: &Lookup, deadline: Instant) -> Option<Observation> {
        assert!(deadline > Instant::now());
        let evidence = match &lookup.key {
            Key::CreateToken(token) => Evidence::Guest(Box::new(
                self.guests
                    .values()
                    .find(|guest| guest.identity.create_token == *token)?
                    .clone(),
            )),
            Key::Guest(id)
                if self.tombstones.get(id).is_some_and(|disposed| {
                    disposed.owner == lookup.owner
                        && disposed.host == lookup.host
                        && !self.overlays.contains(&disposed.overlay)
                }) =>
            {
                Evidence::Disposed
            }
            Key::Guest(id) => Evidence::Guest(Box::new(self.guests.get(id)?.clone())),
        };
        Some(Observation {
            lookup: lookup.clone(),
            evidence,
        })
    }

    fn dispose(
        &mut self,
        expected: &Guest,
        operation: &str,
        deadline: Instant,
    ) -> Option<Observation> {
        assert!(deadline > Instant::now());
        let id = &expected.identity.id;
        if self.wake_before_disposal {
            self.guests.get_mut(id)?.drained = false;
        }
        // This is one atomic comparison in the simulated hypervisor.
        let observed = self.guests.get(id)?;
        if observed.identity != expected.identity || !observed.drained {
            return None;
        }
        assert!(expected.drained);
        self.guests.remove(id)?;
        self.disposals.push(id.clone());
        if !self.synchronous_dispose {
            // The writable overlay remains. No proof until it is gone.
            return None;
        }
        self.finish_disposal(expected);
        Some(Observation {
            lookup: Lookup {
                host: expected.identity.host.clone(),
                owner: expected.identity.owner.clone(),
                key: Key::Guest(id.clone()),
                operation: operation.into(),
                query: Query::Settle,
            },
            evidence: Evidence::Disposed,
        })
    }
}
