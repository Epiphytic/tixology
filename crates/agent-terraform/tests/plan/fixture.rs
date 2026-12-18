use super::*;

pub(super) const NOW: u64 = 1_000;

pub(super) fn key(index: u64) -> String {
    format!("{index:064x}")
}

pub(super) struct Fixture {
    _root: tempfile::TempDir,
    pub db: PathBuf,
    pub definition: Definition,
    pub policy: Policy,
}

impl Fixture {
    pub fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
            .unwrap();
        let db = root.path().join("provider.sqlite");
        let definition = Definition {
            provider: "terraform".into(),
            workspace: Workspace {
                backend: "fixture-backend".into(),
                name: "workspace".into(),
                lineage: "lineage-1".into(),
            },
            address: "module.vm.fixture".into(),
            reviewer: public_key(&key(3)).unwrap(),
            capabilities: BTreeSet::from(["linux".into()]),
            cost: 1,
            max_cost: 1,
            provision_until_ms: 2_000,
        };
        let policy = Policy {
            project: "project".into(),
            operator: public_key(&key(1)).unwrap(),
            generation: 1,
            providers: [(definition.provider.clone(), definition.provider().unwrap())].into(),
            statics: vec![],
        };
        Self {
            _root: root,
            db,
            definition,
            policy,
        }
    }

    pub fn ledger(&self) -> Ledger {
        Ledger::create(&self.db, &self.policy).unwrap()
    }

    pub fn auth(&self, shortage: &str, nonce: &str, action: Action) -> Authorization {
        let intent = tixology_agent_provider::Intent {
            provider: self.definition.provider.clone(),
            shortage: shortage.into(),
            nonce: nonce.into(),
            issued_at: NOW,
            expires_at: NOW + 1_000,
            action,
        };
        let grant = sign_grant(
            &key(1),
            Grant {
                issuer: self.policy.operator.clone(),
                recipient: public_key(&key(2)).unwrap(),
                scope: intent.scope(&self.policy.project, 1),
                permissions: [Permission::Provision].into(),
                issued_at: 1,
                expires_at: 3_000,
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

    pub fn review(&self, state: &State, owner: &Fence, verb: Verb) -> ApprovedPlan {
        let projection = Projection {
            workspace: state.workspace.clone(),
            prior_serial: state.serial,
            prior_digest: state.digest().unwrap(),
            changes: vec![Change {
                address: self.definition.address.clone(),
                verb,
            }],
        };
        let saved_plan = serde_json::to_vec(&projection).unwrap();
        let review = Review {
            projection,
            untouched_digest: state.untouched_digest(&self.definition.address).unwrap(),
            plan_sha256: Sha256::digest(&saved_plan).into(),
            owner: owner.clone(),
            issued_at_ms: NOW,
            expires_at_ms: NOW + 1_000,
        };
        let approval =
            sign_request(&key(3), review.request(&self.definition.reviewer).unwrap()).unwrap();
        ApprovedPlan {
            review,
            approval,
            saved_plan,
        }
    }
}

pub(super) fn reserve(fixture: &Fixture, ledger: &mut Ledger, shortage: &str) -> Allocation {
    ledger
        .reserve(
            &fixture.auth(
                shortage,
                &format!("reserve-{shortage}"),
                Action::Reserve(Demand {
                    shortage: shortage.into(),
                    capabilities: ["linux".into()].into(),
                    units: 1,
                    host_key: public_key(&key(4)).unwrap(),
                }),
            ),
            NOW,
        )
        .unwrap()
}

pub(super) struct Sim {
    pub state: State,
    pub locked: bool,
    pub contended: bool,
    pub lose_reply: bool,
    pub no_effect: bool,
    pub extra_change: bool,
    pub drained: bool,
    pub applies: usize,
    pub receipts: BTreeMap<String, Completion>,
    pub fenced_review: Option<[u8; 32]>,
}

impl Sim {
    pub fn new(definition: &Definition) -> Self {
        let state = State {
            workspace: definition.workspace.clone(),
            serial: 42,
            entries: [(
                "keep.resource".into(),
                Entry {
                    id: "foreign".into(),
                    owner: None,
                    units: 1,
                    fingerprint: [1; 32],
                },
            )]
            .into(),
        };
        Self {
            state,
            locked: false,
            contended: false,
            lose_reply: false,
            no_effect: false,
            extra_change: false,
            drained: false,
            applies: 0,
            receipts: BTreeMap::new(),
            fenced_review: None,
        }
    }
}

pub(super) struct Lock<'a>(&'a mut Sim);

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        self.0.locked = false;
    }
}

impl Backend for Sim {
    type Lock<'a> = Lock<'a>;
    fn lock(&mut self, workspace: &Workspace, deadline: Instant) -> Option<Self::Lock<'_>> {
        if self.contended
            || self.locked
            || Instant::now() >= deadline
            || self.state.workspace != *workspace
        {
            return None;
        }
        self.locked = true;
        Some(Lock(self))
    }
}

impl LockedWorkspace for Lock<'_> {
    fn workspace(&self) -> &Workspace {
        &self.0.state.workspace
    }
    fn state(&mut self, deadline: Instant) -> Option<State> {
        assert!(self.0.locked && Instant::now() < deadline);
        Some(self.0.state.clone())
    }

    fn inspect_plan(&mut self, plan: &[u8], deadline: Instant) -> Option<Projection> {
        assert!(self.0.locked && Instant::now() < deadline);
        let mut projection: Projection = serde_json::from_slice(plan).unwrap();
        if self.0.extra_change {
            projection.changes.push(Change {
                address: "keep.resource".into(),
                verb: Verb::Delete,
            });
        }
        Some(projection)
    }

    fn apply(&mut self, action: &Apply<'_>, deadline: Instant) -> bool {
        assert!(self.0.locked && Instant::now() < deadline);
        assert!(!self.0.receipts.contains_key(action.operation));
        assert!(matches_reviewed_plan(
            action.saved_plan,
            action.review.plan_sha256
        ));
        assert_eq!(self.0.state.serial, action.review.projection.prior_serial);
        assert_eq!(
            self.0.state.digest().unwrap(),
            action.review.projection.prior_digest
        );
        self.0.applies += 1;
        if self.0.no_effect {
            self.0.receipts.insert(
                action.operation.into(),
                Completion {
                    operation: action.operation.into(),
                    review_digest: action.review_digest,
                    state_digest: self.0.state.digest().unwrap(),
                    outcome: Outcome::NoEffect,
                },
            );
            return false;
        }
        let change = &action.review.projection.changes[0];
        match change.verb {
            Verb::Create => assert!(
                self.0
                    .state
                    .entries
                    .insert(
                        change.address.clone(),
                        Entry {
                            id: "immutable-native".into(),
                            owner: Some(action.review.owner.clone()),
                            units: 1,
                            fingerprint: [2; 32],
                        }
                    )
                    .is_none()
            ),
            Verb::Delete => {
                let removed = self.0.state.entries.remove(&change.address).unwrap();
                assert_eq!(removed.owner.as_ref(), Some(&action.review.owner));
                assert!(self.0.drained);
            }
            _ => panic!("unapproved mutation"),
        }
        self.0.state.serial += 1;
        self.0.receipts.insert(
            action.operation.into(),
            Completion {
                operation: action.operation.into(),
                review_digest: action.review_digest,
                state_digest: self.0.state.digest().unwrap(),
                outcome: Outcome::Applied,
            },
        );
        !self.0.lose_reply
    }

    fn completion(&mut self, operation: &str, deadline: Instant) -> Option<Completion> {
        assert!(self.0.locked && Instant::now() < deadline);
        self.0.receipts.get(operation).cloned().or_else(|| {
            Some(Completion {
                operation: operation.into(),
                review_digest: self.0.fenced_review?,
                state_digest: self.0.state.digest().ok()?,
                outcome: Outcome::NoEffect,
            })
        })
    }

    fn drained(&mut self, entry: &Entry, deadline: Instant) -> bool {
        assert!(self.0.locked && Instant::now() < deadline);
        self.0.drained && self.0.state.entries.values().any(|item| item == entry)
    }
}
