mod ledger;
mod podman;
mod policy;
mod process;
mod supervisor;

use std::{
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use ledger::Ledger;
use podman::Podman;
use policy::{Definition, MAX_FRAME, Request};

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
struct Error(&'static str);

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self("local executor I/O failed")
    }
}

struct Args {
    definition: PathBuf,
    state: PathBuf,
    recover: bool,
}

impl Args {
    fn parse() -> Result<Self> {
        let mut values = std::env::args_os().skip(1);
        let mut definition = None;
        let mut state = None;
        let mut recover = false;
        let usage = Error("expected --definition ABS_PATH --state ABS_DIR [--recover]");
        while let Some(flag) = values.next() {
            match flag.to_str() {
                Some("--definition") if definition.is_none() => {
                    definition = values.next().map(PathBuf::from)
                }
                Some("--state") if state.is_none() => state = values.next().map(PathBuf::from),
                Some("--recover") if !recover => recover = true,
                _ => return Err(usage),
            }
        }
        match (definition, state) {
            (Some(definition), Some(state)) if definition.is_absolute() && state.is_absolute() => {
                Ok(Self {
                    definition,
                    state,
                    recover,
                })
            }
            _ => Err(usage),
        }
    }
}

fn read_request(input: &mut impl BufRead) -> Result<Request> {
    let mut frame = Vec::new();
    input
        .take((MAX_FRAME + 1) as u64)
        .read_until(b'\n', &mut frame)?;
    if frame.len() > MAX_FRAME || frame.pop() != Some(b'\n') {
        return Err(Error("expected one bounded newline-terminated request"));
    }
    Request::parse(&frame)
}

fn emit(output: &mut impl Write, value: serde_json::Value) -> Result<()> {
    serde_json::to_writer(&mut *output, &value)
        .map_err(|_| Error("could not write executor protocol reply"))?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn run() -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Err(Error("tix-agent-exec requires Linux rootless Podman"));
    }
    let args = Args::parse()?;
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || uid != unsafe { libc::getuid() } {
        return Err(Error("executor requires a dedicated non-root account"));
    }
    let definition = Definition::load(&args.definition)?;
    let mut stdin = BufReader::new(io::stdin());
    let request = read_request(&mut stdin)?;
    let ledger = Ledger::open(&args.state, uid)?;
    let runtime = Podman::open(uid, ledger.hooks(uid)?)?;
    let mut stdout = io::stdout().lock();
    let result = if args.recover {
        definition.check_recovery_binding(&request)?;
        supervisor::recover(&runtime, &ledger, &request, uid)?
    } else {
        let cancelled = Arc::new(AtomicBool::new(false));
        let notify = Arc::clone(&cancelled);
        std::thread::Builder::new()
            .name("executor-cancellation".into())
            .spawn(move || {
                let mut cancellation = Vec::new();
                let _ = stdin
                    .take((MAX_FRAME + 1) as u64)
                    .read_until(b'\n', &mut cancellation);
                notify.store(true, Ordering::Release);
            })?;
        supervisor::execute(
            &runtime,
            &ledger,
            &request,
            &definition,
            uid,
            &cancelled,
            |phase| {
                emit(
                    &mut stdout,
                    serde_json::json!({"event":"progress","phase":phase}),
                )
            },
        )?
    };
    emit(
        &mut stdout,
        serde_json::json!({
            "event":"result","outcome":result.outcome,"detail":result.detail.text()
        }),
    )
}

fn main() {
    if let Err(error) = run() {
        eprintln!("tix-agent-exec: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests;
