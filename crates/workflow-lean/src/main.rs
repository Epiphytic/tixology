mod model;

use std::{
    env,
    error::Error,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    process::ExitCode,
};
use tixology_workflow::{MAX_SOURCE_BYTES, Package, ValidationError};

fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = arguments.as_slice() else {
        return Err(io::Error::other("usage: workflow-lean PACKAGE.ttl NEW_OUTPUT_DIR").into());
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
    fs::create_dir(output)?;
    let generated = output.join("Generated.lean");
    let manifest = output.join("manifest.json");
    let result =
        fs::write(&generated, bundle.lean).and_then(|()| fs::write(&manifest, bundle.manifest));
    if result.is_err() {
        let _ = fs::remove_file(generated);
        let _ = fs::remove_file(manifest);
        let _ = fs::remove_dir(output);
    }
    result?;
    Ok(())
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
