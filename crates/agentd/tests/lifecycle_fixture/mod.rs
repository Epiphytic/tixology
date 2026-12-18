pub fn policy() -> tixology_agent_host::LedgerPolicy {
    use tixology_agent_host::{
        Arch, Budget, Capability, Enrollment, HostSpec, LedgerPolicy, Operation, Os, Runtime,
        Sandbox, sign_enrollment,
    };
    let operator = format!("{:064x}", 1);
    let public_key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    LedgerPolicy {
        operator: tixology_identity::public_key(&operator).unwrap(),
        enrollment: sign_enrollment(
            &operator,
            Enrollment {
                project: "fixture".into(),
                host: HostSpec {
                    id: "host".into(),
                    dedicated_account: "listener".into(),
                    public_key,
                    os: Os::Linux,
                    arch: Arch::X86_64,
                    maximum: Budget {
                        slots: 4,
                        cpu_millis: 4000,
                        memory_mib: 4096,
                    },
                    sandboxes: [Sandbox::Namespaces].into(),
                    runtimes: [(Runtime::Codex, "1.0".into())].into(),
                    capabilities: [Capability::Build].into(),
                    operations: [Operation::Admit].into(),
                },
            },
        )
        .unwrap(),
        cadence_ms: 1000,
        ttl_ms: 10000,
        max_recovery_attempts: 2,
    }
}

pub fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub fn signed_control(
    epoch: u64,
    generation: u64,
    sequence: u64,
    action: tixology_agent_host::ControlAction,
) -> tixology_agent_host::Signed<tixology_agent_host::AgentControl> {
    let now = timestamp();
    tixology_agent_host::sign_agent_control(
        &format!("{:064x}", 1),
        tixology_agent_host::AgentControl {
            project: "fixture".into(),
            host: "host".into(),
            agent: "builder".into(),
            epoch,
            generation,
            sequence,
            action,
            issued_at: now,
            expires_at: now + 5000,
        },
    )
    .unwrap()
}
