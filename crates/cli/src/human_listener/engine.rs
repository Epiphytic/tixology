use super::*;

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
    let source = path.join("engine-in");
    let receipt = path.join("engine-out");
    write_private(&source, input.as_bytes())?;
    let stdout = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&receipt)?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["human-listener", "--root"])
        .arg(&local.root)
        .arg("supervise")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::null())
        .env_clear();
    if writable {
        command.arg("--write");
    }
    if local.draining.load(Ordering::Acquire) || !authorized() {
        write_private(&path.join("supervisor-stopped"), b"not started")?;
        fs::remove_file(source)?;
        fs::remove_file(receipt)?;
        return Err(why("launch authority ended"));
    }
    write_private(&path.join("supervisor-intent"), b"supervisor launch")?;
    let mut child = Supervisor(match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            write_private(&path.join("supervisor-stopped"), b"not started")?;
            return Err(error.into());
        }
    });
    let deadline = Instant::now() + TURN_LIMIT + Duration::from_secs(1);
    let mut recheck = Instant::now() + Duration::from_millis(400);
    let result = loop {
        if let Some(exit) = child.0.try_wait()? {
            if exit.success() && authorized() {
                break read_private(&receipt).and_then(|bytes| {
                    if bytes.len() as u64 > MAX_INPUT {
                        return Err(why("coding adapter output exceeds the limit"));
                    }
                    String::from_utf8(bytes).map_err(Into::into)
                });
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
    fs::remove_file(source)?;
    fs::remove_file(receipt)?;
    result
}

pub(super) fn supervise(engine: &Path, directory: &Path, writable: bool) -> crate::Result<()> {
    let workspace = private_dir(&directory.join("workspace"), false)?;
    let home = private_dir(&directory.join("home"), false)?;
    let mut process = sandbox(engine, &workspace, &home, writable)?;
    process
        .stdin(File::open(directory.join("engine-in"))?)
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
