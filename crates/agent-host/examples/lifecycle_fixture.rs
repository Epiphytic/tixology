//! Disposable local QA signer. The fixed keys are public test data.
//!
//! Run `host-create CHECKPOINT ANCHOR` before reboot and
//! `host-restore CHECKPOINT ANCHOR` afterward. Use separate existing
//! directories for the checkpoint and independently retained anchor.
//! Both commands print the same validated summary for comparison.

use std::{
    io::{self, Read},
    path::PathBuf,
};

#[path = "lifecycle_fixture/host.rs"]
mod host_fixture;

fn fixture_platform() -> Result<(Os, Arch), Box<dyn std::error::Error>> {
    let os = match std::env::consts::OS {
        "linux" => Os::Linux,
        "macos" => Os::Macos,
        _ => return Err("fixture requires Linux or macOS".into()),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => Arch::X86_64,
        "aarch64" => Arch::Aarch64,
        _ => return Err("fixture requires x86_64 or aarch64".into()),
    };
    Ok((os, arch))
}

use tixology_agent_host::{
    Arch, Budget, Capability, Enrollment, HostSpec, LedgerPolicy, Operation, Os, Runtime, Sandbox,
    sign_agent_control, sign_agent_report, sign_enrollment,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let operator = format!("{:064x}", 1);
    let host = format!("{:064x}", 2);
    let mut args = std::env::args_os().skip(1);
    let mode = args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .ok_or("expected policy, control, report, host-create, or host-restore")?;
    if matches!(mode.as_str(), "host-create" | "host-restore") {
        let checkpoint = PathBuf::from(args.next().ok_or("expected checkpoint path")?);
        let floor = PathBuf::from(args.next().ok_or("expected independent anchor path")?);
        if args.next().is_some() {
            return Err("unexpected host fixture argument".into());
        }
        let value = host_fixture::run(&mode, &checkpoint, &floor, &operator, &host)?;
        println!("{value}");
        return Ok(());
    }
    let mut input = Vec::new();
    if mode != "policy" {
        io::stdin().take(8193).read_to_end(&mut input)?;
        if input.len() > 8192 {
            return Err("fixture input exceeds limit".into());
        }
    }
    let value = match mode.as_str() {
        "policy" => {
            let (os, arch) = fixture_platform()?;
            serde_json::to_value(LedgerPolicy {
                operator: tixology_identity::public_key(&operator)?,
                enrollment: sign_enrollment(
                    &operator,
                    Enrollment {
                        project: "project".into(),
                        host: HostSpec {
                            id: "host".into(),
                            dedicated_account: "fixture-worker".into(),
                            public_key: tixology_identity::public_key(&host)?,
                            os,
                            arch,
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
            })?
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_platform_matches_compiled_host() {
        let (os, arch) = fixture_platform().unwrap();
        assert_eq!(os == Os::Macos, cfg!(target_os = "macos"));
        assert_eq!(arch == Arch::Aarch64, cfg!(target_arch = "aarch64"));
    }
}
