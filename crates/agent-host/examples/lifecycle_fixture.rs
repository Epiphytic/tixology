//! Disposable local QA signer. The fixed keys are public test data.

use std::io::{self, Read};

use tixology_agent_host::{
    Arch, Budget, Capability, Enrollment, HostSpec, LedgerPolicy, Operation, Os, Runtime, Sandbox,
    sign_agent_control, sign_agent_report, sign_enrollment,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let operator = format!("{:064x}", 1);
    let host = format!("{:064x}", 2);
    let mode = std::env::args()
        .nth(1)
        .ok_or("expected policy, control, or report")?;
    let mut input = Vec::new();
    if mode != "policy" {
        io::stdin().take(8193).read_to_end(&mut input)?;
        if input.len() > 8192 {
            return Err("fixture input exceeds limit".into());
        }
    }
    let value = match mode.as_str() {
        "policy" => serde_json::to_value(LedgerPolicy {
            operator: tixology_identity::public_key(&operator)?,
            enrollment: sign_enrollment(
                &operator,
                Enrollment {
                    project: "project".into(),
                    host: HostSpec {
                        id: "host".into(),
                        dedicated_account: "fixture-worker".into(),
                        public_key: tixology_identity::public_key(&host)?,
                        os: Os::Linux,
                        arch: Arch::Aarch64,
                        maximum: Budget {
                            slots: 2,
                            cpu_millis: 1000,
                            memory_mib: 1024,
                        },
                        sandboxes: [Sandbox::Container].into(),
                        runtimes: [(Runtime::Sol, "1.2.3".into())].into(),
                        capabilities: [Capability::Test].into(),
                        operations: [Operation::Admit].into(),
                    },
                },
            )?,
            cadence_ms: 1_000,
            ttl_ms: 5_000,
            max_recovery_attempts: 2,
        })?,
        "control" => serde_json::to_value(sign_agent_control(
            &operator,
            serde_json::from_slice(&input)?,
        )?)?,
        "report" => {
            serde_json::to_value(sign_agent_report(&host, serde_json::from_slice(&input)?)?)?
        }
        _ => return Err("expected policy, control, or report".into()),
    };
    println!("{value}");
    Ok(())
}
