mod agent_knowledge_cases;
mod budget;
mod fleet_separation;
mod model;
mod ontology_drift;
mod qualification;
mod quality_cases;
mod ratchet;

use std::{
    env,
    error::Error,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};
use tixology_workflow::{MAX_SOURCE_BYTES, Package, ValidationError};

fn usage() -> io::Error {
    io::Error::other(
        "usage: workflow-lean PACKAGE.ttl NEW_OUTPUT_DIR\n       \
         workflow-lean {qualify,verify-qualification} PACKAGE.ttl OUTPUT_DIR --lean ABSOLUTE_LEAN\n       \
         workflow-lean {verify-quality,verify-budget,verify-ratchet,verify-agent-knowledge,verify-graph-safety,verify-fleet-separation} --lean ABSOLUTE_LEAN\n       \
         workflow-lean export-ontology-drift [--repo REPO_ROOT] [--require-plugin-skills] [--require-enabled-registered] --out NEW_OUTPUT_DIR\n       \
         workflow-lean verify-ontology-drift [--repo REPO_ROOT] [--require-plugin-skills] [--require-enabled-registered] [--bundle EXPORTED_DIR] --lean ABSOLUTE_LEAN",
    )
}

struct DriftArgs {
    repo_root: PathBuf,
    policy: ontology_drift::DriftPolicy,
    target: PathBuf,
    bundle_dir: Option<PathBuf>,
}

fn parse_drift_args(args: &[std::ffi::OsString], require_lean: bool) -> io::Result<DriftArgs> {
    let mut repo_root = PathBuf::from(".");
    let mut policy = ontology_drift::DriftPolicy::default();
    let mut target: Option<PathBuf> = None;
    let mut bundle_dir: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].to_str().ok_or_else(usage)?;
        match flag {
            "--repo" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(usage)?;
                repo_root = PathBuf::from(value);
            }
            "--require-plugin-skills" => {
                policy.require_plugin_skills = true;
            }
            "--require-enabled-registered" => {
                policy.require_enabled_plugins_registered = true;
            }
            "--bundle" if require_lean => {
                idx += 1;
                let value = args.get(idx).ok_or_else(usage)?;
                bundle_dir = Some(PathBuf::from(value));
            }
            "--lean" if require_lean => {
                idx += 1;
                let value = args.get(idx).ok_or_else(usage)?;
                target = Some(PathBuf::from(value));
            }
            "--out" if !require_lean => {
                idx += 1;
                let value = args.get(idx).ok_or_else(usage)?;
                target = Some(PathBuf::from(value));
            }
            _ => return Err(usage()),
        }
        idx += 1;
    }
    let Some(target) = target else {
        return Err(usage());
    };
    Ok(DriftArgs {
        repo_root,
        policy,
        target,
        bundle_dir,
    })
}

fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    if let Some(first) = arguments.first().and_then(|s| s.to_str()) {
        if first == "export-ontology-drift" {
            let parsed = parse_drift_args(&arguments[1..], false)?;
            let bundle = ontology_drift::render_bundle(&parsed.repo_root, parsed.policy)?;
            ontology_drift::write_bundle(&bundle, &parsed.target)?;
            for warning in &bundle.warnings {
                eprintln!("warning: {warning}");
            }
            return Ok(());
        }
        if first == "verify-ontology-drift" {
            let parsed = parse_drift_args(&arguments[1..], true)?;
            return Ok(qualification::verify_ontology_drift(
                &parsed.repo_root,
                parsed.policy,
                parsed.bundle_dir.as_deref(),
                &parsed.target,
            )?);
        }
    }
    if let [mode, option, lean] = arguments.as_slice()
        && option == "--lean"
    {
        match mode.to_str() {
            Some("verify-agent-knowledge") => {
                return Ok(qualification::verify_agent_knowledge(Path::new(lean))?);
            }
            Some("verify-graph-safety") => {
                return Ok(qualification::verify_graph_safety(Path::new(lean))?);
            }
            Some("verify-quality") => return Ok(qualification::verify_quality(Path::new(lean))?),
            Some("verify-budget") => return Ok(qualification::verify_budget(Path::new(lean))?),
            Some("verify-ratchet") => return Ok(qualification::verify_ratchet(Path::new(lean))?),
            Some("verify-fleet-separation") => {
                return Ok(qualification::verify_fleet_separation(Path::new(lean))?);
            }
            _ => {}
        }
    }
    let (input, output, qualification) = match arguments.as_slice() {
        [input, output] => (input, output, None),
        [mode, input, output, option, lean]
            if (mode == "qualify" || mode == "verify-qualification") && option == "--lean" =>
        {
            (input, output, Some((lean, mode == "verify-qualification")))
        }
        _ => return Err(usage().into()),
    };
    let mut source = String::new();
    File::open(input)?
        .take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_string(&mut source)?;
    if source.len() > MAX_SOURCE_BYTES {
        return Err(ValidationError::Limit.into());
    }

    let package = Package::parse_turtle(&source)?;
    let bundle = model::render(&package)?;
    let output = Path::new(output);
    if let Some((lean, replay)) = qualification {
        qualification::run(&bundle, output, Path::new(lean), replay)?;
    } else {
        write_bundle(&bundle, output, None)?;
    }
    Ok(())
}

fn write_bundle(bundle: &model::Bundle, output: &Path, receipt: Option<&str>) -> io::Result<()> {
    fs::create_dir(output)?;
    let generated = output.join("Generated.lean");
    let manifest = output.join("manifest.json");
    let qualification = output.join("qualification.json");
    let result = fs::write(&generated, &bundle.lean)
        .and_then(|()| fs::write(&manifest, &bundle.manifest))
        .and_then(|()| receipt.map_or(Ok(()), |receipt| fs::write(&qualification, receipt)));
    if result.is_err() {
        let _ = fs::remove_file(generated);
        let _ = fs::remove_file(manifest);
        let _ = fs::remove_file(qualification);
        let _ = fs::remove_dir(output);
    }
    result
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
