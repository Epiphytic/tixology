pub use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
pub use tixology_agent_provider::{
    Action, Authorization, Demand, Grant, Ledger, Permission, Policy, Provider, StaticHost,
};
pub use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

pub const NOW: u64 = 1_000;

pub fn key(index: u32) -> String {
    format!("{index:064x}")
}

pub fn static_policy() -> Policy {
    Policy {
        project: "conformance".into(),
        operator: public_key(&key(1)).unwrap(),
        generation: 1,
        providers: [(
            "fleet".into(),
            Provider {
                kind: tixology_agent_provider::Kind::Static,
                definition: [1; 32],
                features: [].into(),
                capabilities: ["linux".into()].into(),
                max_concurrency: 0,
                max_cost: 0,
                unit_cost: 0,
            },
        )]
        .into(),
        statics: vec![StaticHost {
            provider: "fleet".into(),
            host: "existing".into(),
            units: 1,
            capabilities: ["linux".into()].into(),
        }],
    }
}

pub fn demand(name: &str, capability: &str, units: u32) -> Demand {
    Demand {
        shortage: name.into(),
        capabilities: [capability.into()].into(),
        units,
        host_key: public_key(&key(4)).unwrap(),
    }
}

pub fn signed(
    policy: &Policy,
    provider: &str,
    shortage: &str,
    nonce: &str,
    action: Action,
) -> Authorization {
    let intent = tixology_agent_provider::Intent {
        provider: provider.into(),
        shortage: shortage.into(),
        nonce: nonce.into(),
        issued_at: NOW,
        expires_at: NOW + 1000,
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
            expires_at: NOW + 2_000,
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

pub fn ledger(policy: &Policy) -> (tempfile::TempDir, PathBuf, Ledger) {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
        .unwrap();
    let path = directory.path().join("provider.sqlite");
    let ledger = Ledger::create(&path, policy).unwrap();
    (directory, path, ledger)
}
