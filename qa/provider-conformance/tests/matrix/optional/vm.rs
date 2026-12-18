use super::*;
use tixology_agent_localvm::*;

pub(super) fn definition(image: PathBuf) -> Definition {
    Definition {
        provider: "vm".into(),
        host: "fixture-host".into(),
        image,
        image_sha256: Sha256::digest(b"matrix image").into(),
        export_root: None,
        mounts: vec![],
        network: Network::Disconnected,
        disk_mib: 512,
        memory_mib: 512,
        vcpus: 1,
        capabilities: ["vm".into()].into(),
        cost: 1,
        max_cost: 1,
        max_concurrency: 1,
        provision_until_ms: 2_000,
        guest_expiry_ms: 8_000,
    }
}
#[derive(Default)]
pub(super) struct Transport {
    pub creates: u32,
    pending: Option<Lookup>,
}
impl Hypervisor for Transport {
    fn create(&mut self, request: &Boot<'_>, _: Instant) -> Option<Observation> {
        assert_eq!(request.isolation.network, Network::Disconnected);
        self.creates += 1;
        self.pending = Some(Lookup {
            host: request.host.into(),
            owner: request.owner.clone(),
            key: Key::CreateToken(request.token.into()),
            operation: request.token.into(),
            query: Query::Settle,
        });
        None
    }
    fn lookup(&mut self, request: &Lookup, _: Instant) -> Option<Observation> {
        assert_eq!(self.pending.as_ref(), Some(request));
        Some(Observation {
            lookup: request.clone(),
            evidence: Evidence::Disposed,
        })
    }
    fn dispose(&mut self, _: &Guest, _: &str, _: Instant) -> Option<Observation> {
        panic!("no guest created")
    }
}
