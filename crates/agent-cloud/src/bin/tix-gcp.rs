use std::{
    process::ExitCode,
    time::{Duration, Instant},
};

use tixology_agent_cloud::gcp::http::{GcloudTransport, probe_inventory};

const USAGE: &str = "Usage: tix-gcp probe --project ID [--zone ZONE]";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    let command = args.next();
    let command_is_probe = command.as_deref().is_some_and(|arg| arg == "probe");
    let help = if command_is_probe {
        args.peek()
            .is_some_and(|arg| arg == "--help" || arg == "-h")
    } else {
        command
            .as_deref()
            .is_some_and(|arg| arg == "--help" || arg == "-h")
    };
    if help {
        println!(
            "{USAGE}\n\nRun a read-only Compute Engine inventory probe. Managed instances have the tix-managed=true label."
        );
        return ExitCode::SUCCESS;
    }
    let mut project = None;
    let mut zone = None;
    let mut valid = command_is_probe;
    while valid && let Some(flag) = args.next() {
        let value = args.next().and_then(|arg| arg.into_string().ok());
        valid = value.is_some();
        match flag.to_str() {
            Some("--project") if project.is_none() => project = value,
            Some("--zone") if zone.is_none() => zone = value,
            _ => valid = false,
        }
    }

    let Some(mut transport) = project
        .as_deref()
        .filter(|_| valid)
        .and_then(GcloudTransport::read_only)
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let Some(count) = probe_inventory(&mut transport, zone.as_deref(), deadline) else {
        eprintln!("Compute Engine inventory probe failed or returned incomplete results.");
        eprintln!(
            "Check gcloud auth list, the project and zone, whether the Compute Engine API is enabled, and compute.instances.list access."
        );
        return ExitCode::FAILURE;
    };
    println!(
        "instances={} managed_instances={}",
        count.instances, count.managed_instances
    );
    ExitCode::SUCCESS
}
