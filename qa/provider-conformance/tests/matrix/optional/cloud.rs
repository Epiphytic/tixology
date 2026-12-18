use super::*;
use tixology_agent_cloud::*;

pub(super) fn definition() -> Definition {
    Definition {
        provider: "cloud".into(),
        account: "local-test".into(),
        image: "pinned".into(),
        region: "fixture".into(),
        machines: BTreeMap::from([(1, "small".into()), (3, "large".into())]),
        capabilities: BTreeSet::from(["cloud".into(), "linux".into()]),
        unit_cost: 1,
        max_instance_cost: 3,
        max_total_cost: 3,
        max_concurrency: 1,
        provision_until_ms: 2_000,
        instance_expiry_ms: 8_000,
        resize: false,
    }
}

#[derive(Default)]
pub(super) struct Transport {
    pub creates: u32,
    pub deletes: u32,
    pub instance: Option<Instance>,
}

impl CloudApi for Transport {
    fn create(&mut self, request: &Create, _: Instant) -> Option<Snapshot> {
        self.creates += 1;
        self.instance = Some(Instance {
            identity: Identity {
                fence: request.owner.clone(),
                id: "cloud-instance".into(),
                create_token: request.token.clone(),
            },
            placement: request.placement.clone(),
            drained: false,
        });
        None
    }
    fn lookup(&mut self, request: &Lookup, _: Instant) -> Option<Snapshot> {
        Some(Snapshot {
            lookup: request.clone(),
            evidence: match request.mode {
                LookupMode::Current => Evidence::Instance(Box::new(self.instance.clone()?)),
                LookupMode::Settle => Evidence::Applied(Box::new(self.instance.clone()?)),
            },
        })
    }
    fn resize(&mut self, _: &Change, _: &Placement, _: Instant) -> Option<Snapshot> {
        panic!("unsupported")
    }
    fn delete(&mut self, request: &Change, _: Instant) -> Option<Snapshot> {
        let expected = self.instance.take().unwrap();
        assert_eq!(request.expected, expected);
        self.deletes += 1;
        Some(Snapshot {
            lookup: Lookup {
                account: expected.placement.account,
                region: expected.placement.region,
                owner: expected.identity.fence,
                key: LookupKey::Instance(expected.identity.id),
                mode: LookupMode::Settle,
                operation: request.token.clone(),
            },
            evidence: Evidence::Absent,
        })
    }
}
