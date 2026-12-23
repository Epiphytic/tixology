use super::*;
use std::io::{Seek, SeekFrom};
use tixology_agent_transport::ProcessBootScope;

const TURN_LIMIT: Duration = Duration::from_secs(25);

struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        // macOS forbids forks, and Linux terminates the isolated PID namespace.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Supervisor(std::process::Child);

impl Drop for Supervisor {
    fn drop(&mut self) {
        // The supervisor stops its adapter when the control pipe closes,
        // including when this listener crashes and cannot execute Drop.
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

pub(super) fn execute(
    local: &Local,
    path: &Path,
    input: &str,
    writable: bool,
    mut authorized: impl FnMut() -> bool,
) -> crate::Result<String> {
    private_dir(&path.join("workspace"), true)?;
    private_dir(&path.join("home"), true)?;
    let mut output = tempfile::tempfile_in(path)?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["human-listener", "--root"])
        .arg(&local.root)
        .arg("supervise")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::null())
        .env_clear();
    if writable {
        command.arg("--write");
    }
    if local.draining.load(Ordering::Acquire) || !authorized() {
        write_private(&path.join("supervisor-stopped"), b"not started")?;
        return Err(why("launch authority ended"));
    }
    let boot = ProcessBootScope::capture()?;
    let mut intent = tempfile::NamedTempFile::new_in(path)?;
    serde_json::to_writer(&mut intent, &boot)?;
    intent.as_file().sync_all()?;
    intent.persist_noclobber(path.join("supervisor-intent"))?;
    File::open(path)?.sync_all()?;
    let mut child = Supervisor(match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            write_private(&path.join("supervisor-stopped"), b"not started")?;
            return Err(error.into());
        }
    });
    let transfer = child
        .0
        .stdin
        .as_mut()
        .ok_or_else(|| why("missing supervisor pipe"))?;
    let input_length = u32::try_from(input.len())?;
    transfer.write_all(&input_length.to_be_bytes())?;
    transfer.write_all(input.as_bytes())?;
    let deadline = Instant::now() + TURN_LIMIT + Duration::from_secs(1);
    let mut recheck = Instant::now() + Duration::from_millis(400);
    let result = loop {
        if let Some(exit) = child.0.try_wait()? {
            if exit.success() && authorized() {
                output.seek(SeekFrom::Start(0))?;
                let mut bytes = Vec::new();
                (&mut output).take(MAX_INPUT + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_INPUT {
                    break Err(why("coding adapter output exceeds the limit"));
                }
                break String::from_utf8(bytes).map_err(Into::into);
            }
            break Err(why("isolated operation did not complete"));
        }
        if Instant::now() >= deadline {
            break Err(why("isolated operation exceeded its deadline"));
        }
        if Instant::now() >= recheck {
            if !authorized() {
                break Err(why("run authority ended"));
            }
            recheck = Instant::now() + Duration::from_millis(400);
        }
        thread::sleep(Duration::from_millis(25));
    };
    drop(child);
    if !path.join("spawn-intent").exists() && !path.join("supervisor-stopped").exists() {
        write_private(&path.join("supervisor-stopped"), b"not started")?;
    }
    if !verified_stopped(path)? {
        return Err(why("sandbox exit could not be verified"));
    }
    result
}

pub(super) fn supervise(engine: &Path, directory: &Path, writable: bool) -> crate::Result<()> {
    let result = supervise_adapter(engine, directory, writable);
    if result.is_err()
        && !directory.join("spawn-intent").exists()
        && !directory.join("supervisor-stopped").exists()
    {
        write_private(&directory.join("supervisor-stopped"), b"not started")?;
    }
    result
}

fn supervise_adapter(engine: &Path, directory: &Path, writable: bool) -> crate::Result<()> {
    let mut stdin = std::io::stdin();
    let mut length = [0; 4];
    stdin.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length);
    if length as usize > model_attachments::MAX_MODEL_ENVELOPE {
        return Err(why("coding adapter input exceeds the limit"));
    }
    let mut input = vec![0; length as usize];
    stdin.read_exact(&mut input)?;
    let workspace = private_dir(&directory.join("workspace"), false)?;
    let home = private_dir(&directory.join("home"), false)?;
    let mut process = sandbox(engine, &workspace, &home, writable)?;
    process
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null())
        .process_group(0);
    unsafe {
        process.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 1024 * 1024,
                rlim_max: 1024 * 1024,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let (done, stopped) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = std::io::stdin().read(&mut [0; 1]);
        let _ = done.send(());
    });
    write_private(&directory.join("spawn-intent"), b"adapter launch")?;
    let mut child = Child(match process.spawn() {
        Ok(child) => child,
        Err(error) => {
            write_private(&directory.join("supervisor-stopped"), b"not started")?;
            return Err(error.into());
        }
    });
    let mut adapter_input = child
        .0
        .stdin
        .take()
        .ok_or_else(|| why("missing adapter pipe"))?;
    thread::spawn(move || {
        let _ = adapter_input.write_all(&input);
    });
    let identity = tixology_agent_transport::ProcessIdentity::capture_child(&child.0)?;
    write_private(
        &directory.join("sandbox-process.json"),
        &serde_json::to_vec(&identity)?,
    )?;
    let deadline = Instant::now() + TURN_LIMIT;
    let result = loop {
        if let Some(exit) = child.0.try_wait()? {
            break if exit.success() {
                Ok(())
            } else {
                Err(why("coding adapter failed"))
            };
        }
        if Instant::now() >= deadline || stopped.try_recv().is_ok() {
            break Err(why("coding adapter stopped"));
        }
        thread::sleep(Duration::from_millis(25));
    };
    drop(child);
    if !identity.verify_stopped()? {
        return Err(why("sandbox exit could not be verified"));
    }
    write_private(&directory.join("supervisor-stopped"), b"stopped")?;
    result
}

pub(super) fn verified_stopped(path: &Path) -> crate::Result<bool> {
    if path.join("supervisor-stopped").exists() {
        return Ok(true);
    }
    let intent = path.join("supervisor-intent");
    if intent.exists()
        && let Ok(boot) = serde_json::from_slice::<ProcessBootScope>(&read_private(&intent)?)
        && boot.confirms_reboot()?
    {
        return Ok(true);
    }
    let identity = path.join("sandbox-process.json");
    if identity.exists() {
        let process: tixology_agent_transport::ProcessIdentity =
            serde_json::from_slice(&read_private(&identity)?)?;
        return Ok(process.verify_stopped_after_restart()?);
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
fn sandbox(engine: &Path, workspace: &Path, home: &Path, writable: bool) -> crate::Result<Command> {
    let exact = |path: &Path| {
        let text = path
            .to_str()
            .ok_or_else(|| why("sandbox path is not UTF-8"))?;
        Ok::<_, Box<dyn std::error::Error>>(serde_json::to_string(text)?)
    };
    let engine_path = exact(engine)?;
    let workspace_path = exact(workspace)?;
    let home_path = exact(home)?;
    let write_workspace = if writable {
        format!("(allow file-write* (subpath {workspace_path}))")
    } else {
        String::new()
    };
    let profile = format!(
        r#"(version 1)(deny default)
         (deny process-fork)
         (allow process-exec (literal {engine_path}) (subpath "/usr/bin") (subpath "/bin"))
         (allow sysctl-read)
         (allow file-read-metadata)
         (allow file-read* (literal "/") (literal {engine_path}) (literal "/dev/null")
           (subpath "/usr/lib") (subpath "/usr/bin") (subpath "/bin")
           (subpath "/System/Library") (subpath "/private/var/db/dyld")
           (subpath {workspace_path}) (subpath {home_path}))
         (allow file-write* (literal "/dev/null") (subpath {home_path}))
         {write_workspace}
         (deny network*)"#
    );
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command
        .args(["-p", &profile])
        .arg(engine)
        .current_dir(workspace)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin");
    Ok(command)
}

#[cfg(target_os = "linux")]
fn sandbox(engine: &Path, workspace: &Path, home: &Path, writable: bool) -> crate::Result<Command> {
    let mut command = Command::new("/usr/bin/bwrap");
    command
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
        ])
        .arg(engine)
        .arg("/engine")
        .arg(if writable { "--bind" } else { "--ro-bind" })
        .arg(workspace)
        .arg("/workspace")
        .arg("--bind")
        .arg(home)
        .arg("/home")
        .args(["--chdir", "/workspace", "--", "/engine"])
        .env_clear()
        .env("HOME", "/home")
        .env("PATH", "/usr/bin:/bin");
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reboot_reconciles_intent_without_a_process_identity() -> crate::Result<()> {
        let temporary = tempfile::tempdir()?;
        let intent = temporary.path().join("supervisor-intent");
        let namespace = if cfg!(target_os = "linux") {
            json!([1, 1])
        } else {
            Value::Null
        };
        let prior = json!({
            "boot":"00000000-0000-4000-8000-000000000001",
            "uid":unsafe { libc::geteuid() },
            "pid_namespace":namespace,
        });
        write_private(&intent, &serde_json::to_vec(&prior)?)?;
        assert!(verified_stopped(temporary.path())?);
        let current = serde_json::to_vec(&ProcessBootScope::capture()?)?;
        fs::write(&intent, current)?;
        assert!(!verified_stopped(temporary.path())?);

        let mut foreign = prior.clone();
        foreign["uid"] = json!((unsafe { libc::geteuid() }) ^ 1);
        fs::write(&intent, serde_json::to_vec(&foreign)?)?;
        assert!(!verified_stopped(temporary.path())?);

        let mut malformed = prior.clone();
        malformed["boot"] = json!("bad");
        fs::write(&intent, serde_json::to_vec(&malformed)?)?;
        assert!(!verified_stopped(temporary.path())?);

        foreign = prior;
        foreign["pid_namespace"] = if cfg!(target_os = "linux") {
            Value::Null
        } else {
            json!([1, 1])
        };
        fs::write(&intent, serde_json::to_vec(&foreign)?)?;
        assert!(!verified_stopped(temporary.path())?);

        fs::write(&intent, b"supervisor launch")?;
        assert!(!verified_stopped(temporary.path())?);
        Ok(())
    }
}
