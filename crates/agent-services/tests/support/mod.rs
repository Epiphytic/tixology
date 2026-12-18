use tixology_identity::public_key;
use tixology_workflow::{
    managed_authority::{AuthorityPolicy, Permission, Principal, Role},
    managed_events::Stream,
};

pub fn key(n: u8) -> String {
    format!("{n:064x}")
}

pub fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

pub fn stream() -> Stream {
    Stream {
        subject: "urn:tixology:managed:resource/fleet/service/local-metrics".into(),
        scope: "fleet".into(),
        generation: 1,
    }
}

pub fn policy(role: Role) -> AuthorityPolicy {
    AuthorityPolicy::new(
        stream(),
        actor(1),
        vec![
            Principal {
                key: actor(1),
                role: Role::Supervisor,
                permissions: [Permission::Execute, Permission::Observe].into(),
            },
            Principal {
                key: actor(2),
                role,
                permissions: [Permission::Execute, Permission::Observe].into(),
            },
        ],
    )
    .unwrap()
}
