use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn benchmark_corpus_matches_the_offline_workload() {
    let expected: std::collections::BTreeSet<_> = (1..=20)
        .map(|index| expected_hash(&payload(index)))
        .collect();
    assert_eq!(expected.len(), 20);
    assert!(!valid_span(0, 1));
    assert!(!valid_span(20, 2));
    assert!(valid_span(1, 20));
}

const SAMPLE_SCHEMA: &str = "tix-placement-benchmark.v1";

fn payload(index: u32) -> Vec<u8> {
    let line = format!("qualification ticket {index:02}\n");
    line.repeat(256 + index as usize).into_bytes()
}

fn hex_sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn expected_hash(input: &[u8]) -> String {
    hex_sha(&input.repeat(8))
}

fn valid_span(start: u32, count: u32) -> bool {
    start != 0 && count != 0 && start.checked_add(count - 1).is_some_and(|end| end <= 20)
}

#[test]
fn benchmark_runner_shell_syntax_is_valid() {
    let source = tempfile::NamedTempFile::new().unwrap();
    for script in [runner(), PREPARE.as_bytes().to_vec()] {
        fs::write(source.path(), script).unwrap();
        assert!(
            Command::new("/bin/sh")
                .arg("-n")
                .arg(source.path())
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(PREPARE.contains(r#"CMD ["/bin/tix-init","-P"]"#));
    assert!(PREPARE.contains("STOPSIGNAL SIGINT"));
    assert!(!PREPARE.contains(r#""/bin/busybox","sleep""#));
}

#[test]
fn benchmark_rejects_prior_home_canary_before_consuming_ticket_input() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let tmp = root.path().join("tmp");
    let work = root.path().join("work");
    for dir in [&home, &tmp, &work] {
        fs::create_dir(dir).unwrap();
    }
    let marker = home.join("tix-prior-assignment");
    fs::write(&marker, "synthetic prior state").unwrap();
    let outcome = Command::new("/bin/sh")
        .args(["-c", WORKLOAD])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("TMPDIR", tmp)
        .current_dir(&work)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!outcome.status.success());
    assert!(outcome.stdout.is_empty());
    assert!(!work.join("ticket.input").exists());
    assert_eq!(fs::read(&marker).unwrap(), b"synthetic prior state");
}

fn ms(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1_000.0
}

// Same deterministic disk writes, reads and hashes in every benchmark arm.
const WORKLOAD: &str = r#"
set -eu
umask 077
[ -z "$(ls -A "$HOME")" ]
[ -z "$(ls -A "$TMPDIR")" ]
[ ! -e ticket.input ]
[ ! -e ticket.effect ]
printf 'synthetic assignment canary\n' >"$HOME/tix-prior-assignment"
cat >ticket.input
for copy in 1 2 3 4 5 6 7 8; do cat ticket.input; done >ticket.effect
df -Pk . | awk 'NR == 2 {printf "%.0f\n", $3 * 1024}' >"$TMPDIR/disk"
sum=$(sha256sum ticket.effect)
printf '%s\n' "${sum%% *}"
cat "$TMPDIR/disk"
rm -- ticket.input ticket.effect "$TMPDIR/disk"
"#;

const VM_WRAPPER: &str = r#"
set -eu
umask 077
dir=$(mktemp -d /tmp/tix-bench-run.XXXXXXXX)
mkdir "$dir/home" "$dir/tmp" "$dir/work"
cd "$dir/work"
env -i HOME="$dir/home" TMPDIR="$dir/tmp" PATH=/usr/bin:/bin /bin/sh -c "$1"
cd /
rm -- "$dir/home/tix-prior-assignment"
rmdir "$dir/home" "$dir/tmp" "$dir/work" "$dir"
"#;

struct Host {
    binary: PathBuf,
    image: File,
    image_sha256: [u8; 32],
    username: String,
}

impl Host {
    fn open() -> Self {
        let binary =
            PathBuf::from(std::env::var_os("TIX_TEST_LIMACTL").expect("pin limactl executable"))
                .canonicalize()
                .unwrap();
        let image =
            File::open(std::env::var_os("TIX_TEST_LIMA_IMAGE").expect("pin local Lima image"))
                .unwrap();
        let mut sha = Sha256::new();
        std::io::copy(&mut &image, &mut sha).unwrap();
        Self {
            binary,
            image,
            image_sha256: sha.finalize().into(),
            username: std::env::var("USER").expect("local fixture account"),
        }
    }
}

struct BenchGuest {
    lima: Lima,
    id: String,
    root: PathBuf,
    lookup: Lookup,
    launch_attempted: bool,
}

impl BenchGuest {
    fn new(host: &Host, index: u32) -> (Self, f64, String) {
        let temp = tempfile::Builder::new()
            .prefix("tb")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let lima = Lima::open(
            host.binary.clone(),
            temp.path().to_owned(),
            host.username.clone(),
        )
        .unwrap();
        let root = temp.keep();
        let owner = Fence {
            project: "bench".into(),
            provider: "lima".into(),
            generation: u64::from(index),
            shortage: "offline-qualification".into(),
            token: [5; 32],
            definition: [6; 32],
            host_key: "bench".into(),
        };
        const TOKEN: &str = "allocate";
        let id = instance_name(&owner, TOKEN).unwrap();
        let lookup = Lookup {
            host: "bench".into(),
            owner: owner.clone(),
            key: Key::Guest(id.clone()),
            operation: TOKEN.into(),
            query: Query::Current,
        };
        let mut guest = Self {
            lima,
            id,
            root,
            lookup,
            launch_attempted: false,
        };
        eprintln!("benchmark disposable Lima state {}", guest.root.display());
        let version = guest.lima.run(&["--version"], long_deadline()).unwrap();
        let version = String::from_utf8(version).unwrap().trim().to_owned();
        let isolation = Isolation {
            image_sha256: host.image_sha256,
            mounts: vec![],
            network: Network::TrustedNat,
            disk_mib: 8192,
            memory_mib: 1024,
            vcpus: 2,
            expires_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 7_200_000,
        };
        let started = Instant::now();
        // The regular adapter returns under the five-second provider budget.
        // Observe the same ownership record until Lima reports ready.
        guest.launch_attempted = true;
        let _ = guest.lima.create(
            &Boot {
                host: "bench",
                owner: &owner,
                token: TOKEN,
                overlay: "tix-overlay-allocate".into(),
                isolation,
                image: &host.image,
                mounts: vec![],
            },
            Instant::now() + crate::adapter::MAX_TIMEOUT,
        );
        let deadline = started + Duration::from_secs(120);
        loop {
            let call = (Instant::now() + crate::adapter::MAX_TIMEOUT).min(deadline);
            if let Some(Observation {
                evidence: Evidence::Guest(status),
                ..
            }) = guest.lima.lookup(&guest.lookup, call)
                && status.boot_ready
            {
                return (guest, ms(started.elapsed()), version);
            }
            assert!(
                Instant::now() < deadline,
                "guest did not become ready within 120s"
            );
            thread::sleep(Duration::from_millis(250));
        }
    }

    fn shell(&self, script: &str, arguments: &[&str], input: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut args = vec![
            "shell",
            "--workdir",
            "/tmp",
            &self.id,
            "--",
            "/bin/sh",
            "-c",
            script,
            "tix-bench",
        ];
        args.extend_from_slice(arguments);
        self.lima.run_with_input(&args, input, long_deadline())
    }

    fn meters(&self) -> Meter {
        let text = self
            .shell(
                r#"set -eu
awk '/^cpu / {printf "%.0f\n", $2+$3+$4+$7+$8+$9; exit}' /proc/stat
awk '/^MemAvailable:/ {print $2}' /proc/meminfo
total=0
for interface in /sys/class/net/*; do
    [ "${interface##*/}" != lo ] || continue
    total=$((total + $(cat "$interface/statistics/rx_bytes")))
done
printf '%s\n' "$total"
"#,
                &[],
                None,
            )
            .unwrap();
        let values: Vec<u64> = std::str::from_utf8(&text)
            .unwrap()
            .split_whitespace()
            .map(|word| word.parse().unwrap())
            .collect();
        let disk = fs::metadata(self.root.join("vm").join(&self.id).join("disk"))
            .unwrap()
            .blocks()
            * 512;
        Meter {
            cpu_ticks: values[0],
            memory_kib: values[1],
            rx_bytes: values[2],
            disk,
        }
    }

    fn finish(&mut self) {
        let deadline = long_deadline();
        let Evidence::Guest(stopped) = self
            .lima
            .stop(&self.lookup, deadline)
            .expect("stop owned fixture")
            .evidence
        else {
            panic!("expected stopped owned fixture");
        };
        assert!(matches!(
            self.lima
                .dispose(&stopped, "benchmark-delete", deadline)
                .expect("dispose owned fixture")
                .evidence,
            Evidence::Disposed
        ));
        assert_eq!(self.lima.status(&self.id, deadline), Some(None));
        assert!(!self.root.join("vm").join(&self.id).exists());
        fs::remove_dir_all(&self.root).unwrap();
    }
}

impl Drop for BenchGuest {
    fn drop(&mut self) {
        if !self.root.exists() {
            return;
        }
        if !self.launch_attempted {
            let _ = fs::remove_dir_all(&self.root);
            return;
        }
        let Some(stamp) = self.lima.instance_stamp(&self.id) else {
            eprintln!("preserved ambiguous fixture state {}", self.root.display());
            return;
        };
        if fs::read_to_string(self.lima.record_dir(&self.id).join("instance"))
            .ok()
            .as_deref()
            != Some(&stamp)
        {
            eprintln!(
                "preserved inconsistent fixture state {}",
                self.root.display()
            );
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let _ = self.lima.run(&["stop", "-f", &self.id], deadline);
        if let Some(Observation {
            evidence: Evidence::Guest(stopped),
            ..
        }) = self.lima.lookup(&self.lookup, deadline)
            && matches!(
                self.lima.dispose(&stopped, "benchmark-delete", deadline),
                Some(Observation {
                    evidence: Evidence::Disposed,
                    ..
                })
            )
            && self.lima.status(&self.id, deadline) == Some(None)
        {
            let _ = fs::remove_dir_all(&self.root);
        }
        if self.root.exists() {
            eprintln!("preserved failed fixture teardown {}", self.root.display());
        }
    }
}

#[derive(Clone, Copy)]
struct Meter {
    cpu_ticks: u64,
    memory_kib: u64,
    rx_bytes: u64,
    disk: u64,
}

fn long_deadline() -> Instant {
    Instant::now() + Duration::from_secs(180)
}

fn verified(output: &[u8], input: &[u8]) -> (String, u64) {
    let text = std::str::from_utf8(output).unwrap();
    let mut lines = text.lines();
    let digest = lines.next().unwrap();
    assert_eq!(
        digest,
        expected_hash(input),
        "deterministic effect does not match"
    );
    let bytes = lines.next().unwrap().parse().unwrap();
    assert!(lines.next().is_none(), "duplicate or extra output effect");
    (digest.to_owned(), bytes)
}

fn vm_sample(host: &Host, index: u32) {
    let (mut guest, startup_ms, lima_version) = BenchGuest::new(host, index);
    let before = guest.meters();
    let input = payload(index);
    let started = Instant::now();
    let result = guest
        .shell(VM_WRAPPER, &[WORKLOAD], Some(&input))
        .expect("offline VM workload");
    let run_ms = ms(started.elapsed());
    let (output_sha256, workspace_bytes) = verified(&result, &input);
    let after = guest.meters();
    let cleanup = Instant::now();
    guest.finish();
    let cleanup_ms = ms(cleanup.elapsed());
    assert!(!guest.root.exists(), "fixture directory remains");
    println!(
        "{}",
        json!({
            "schema": SAMPLE_SCHEMA, "kind":"setup", "mode":"vm", "index":index,
            "guest_boot_ms":startup_ms, "prepare_ms":0, "downloads_bytes":0,
            "guest_boot_rx_bytes":before.rx_bytes, "root_disk_bytes":before.disk,
            "lima_version":lima_version, "podman_version":null,
            "image_sha256":host.image_sha256.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        })
    );
    println!(
        "{}",
        json!({
            "schema":SAMPLE_SCHEMA, "kind":"sample", "mode":"vm", "index":index, "worker":1,
            "startup_ms":startup_ms, "run_ms":run_ms, "cleanup_ms":cleanup_ms,
            "elapsed_ms":startup_ms + run_ms + cleanup_ms, "guest_cpu_ticks":after.cpu_ticks.saturating_sub(before.cpu_ticks),
            "guest_mem_avail_kib_before":before.memory_kib, "guest_mem_avail_kib_after":after.memory_kib,
            "workspace_disk_bytes_before":before.disk, "workspace_disk_bytes_after":after.disk,
            "guest_workspace_fs_used_bytes":workspace_bytes, "guest_rx_bytes":after.rx_bytes.saturating_sub(before.rx_bytes),
            "cache_hit":false, "download_bytes":0, "output_sha256":output_sha256,
        })
    );
}

const PREPARE: &str = r#"
set -eu
umask 077
stage=preflight
trap 'code=$?; if [ "$code" -ne 0 ]; then printf "benchmark preparation failed: %s\n" "$stage" >&2; fi' EXIT
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
stage=apt-index
sudo apt-get -qq update </dev/null >&2
stage=apt-download
sudo apt-get -qq -y --no-install-recommends --download-only install podman busybox-static git dbus-user-session fuse-overlayfs uidmap catatonit </dev/null >&2
find /var/cache/apt/archives -maxdepth 1 -name '*.deb' -type f -printf '%s\n' |
    awk '{sum+=$1} END {printf "%.0f\n",sum}'
stage=apt-install
sudo apt-get -qq -y --no-install-recommends --no-download install podman busybox-static git dbus-user-session fuse-overlayfs uidmap catatonit </dev/null >&2
podman --version
git --version
stage=runner-rootfs
dir=$(mktemp -d /tmp/tix-bench-image.XXXXXXXX)
root="$dir/root"
umask 022
mkdir -p "$root/bin" "$root/usr/local/libexec"
cp /usr/bin/busybox "$root/bin/"
for app in sh find mkdir rmdir rm env cp cat sha256sum df awk ls; do ln -s busybox "$root/bin/$app"; done
cat >"$root/usr/local/libexec/tix-assignment"
chmod 755 "$root/usr/local/libexec/tix-assignment"
init=$(dpkg-query -L catatonit | awk '/\/catatonit$/ && $0 !~ /share/ {print; exit}')
stage=init-capability
[ -x "$init" ]
help=$("$init" -h 2>&1 </dev/null)
case "$help" in *-P*) ;; *) exit 75 ;; esac
cp "$init" "$root/bin/tix-init"
cp --parents /usr/bin/git "$root"
{ ldd /usr/bin/git; ldd "$init" || :; } | awk '$2=="=>" && $3~/^\// {print $3} $1~/^\// {print $1}' |
    while read -r library; do cp -L --parents "$library" "$root"; done
stage=git-fixture
git init -q --bare --initial-branch=main "$root/fixture.git"
git init -q --initial-branch=main "$dir/seed"
printf fixture\\n >"$dir/seed/fixture"
git -C "$dir/seed" add fixture
git -C "$dir/seed" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture
git -C "$dir/seed" push -q "$root/fixture.git" HEAD:refs/heads/main
git -C "$dir/seed" rev-parse HEAD >"$root/fixture-revision"
stage=archive
tar -C "$root" --owner=0 --group=0 --numeric-owner -cf "$dir/rootfs.tar" .
stage=import
podman import --change 'CMD ["/bin/tix-init","-P"]' --change 'STOPSIGNAL SIGINT' "$dir/rootfs.tar" tix-benchmark </dev/null
stage=setup-cleanup
rm -r -- "$dir"
"#;

fn runner() -> Vec<u8> {
    format!(
        r#"#!/bin/sh
set -eu
if [ "$2" = worktree ]; then
    root=$(pwd)
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
    cp -r /fixture.git "$TMPDIR/metadata"
    expected=$(cat /fixture-revision)
    git --git-dir="$TMPDIR/metadata" worktree add --detach "$root/checkout" "$expected" >&2
    cd "$root/checkout"
    [ "$(git rev-parse HEAD)" = "$expected" ]
    [ -z "$(git status --porcelain)" ]
    mkdir "$TMPDIR/effect"
    TMPDIR="$TMPDIR/effect" /bin/sh -c '{}'
    [ -z "$(git status --porcelain)" ]
    cd "$root"
    git --git-dir="$TMPDIR/metadata" worktree remove "$root/checkout" >&2
else
    /bin/sh -c '{}'
fi
"#,
        WORKLOAD.replace('\'', "'\\''"),
        WORKLOAD.replace('\'', "'\\''")
    )
    .into_bytes()
}

struct Prepared {
    image: String,
}

fn prepare(
    host: &Host,
    guest: &BenchGuest,
    mode: &str,
    boot_ms: f64,
    lima_version: &str,
) -> Prepared {
    let started = Instant::now();
    let output = guest.shell(PREPARE, &[], Some(&runner())).expect(
        "prepare pinned synthetic Podman fixture (TIX_TEST_WARM_DEBUG=1 shows the failing stage)",
    );
    let mut parts = std::str::from_utf8(&output).unwrap().lines();
    let downloads_bytes: u64 = parts.next().expect("APT downloads").parse().unwrap();
    let podman_version = parts.next().expect("Podman version");
    let git_version = parts.next().expect("Git version");
    let image = parts
        .next()
        .expect("pinned fixture image")
        .trim()
        .to_owned();
    assert!(podman_version.starts_with("podman version "));
    assert!(git_version.starts_with("git version "));
    assert!(
        image
            .strip_prefix("sha256:")
            .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    assert!(parts.next().is_none());
    let prepare_ms = ms(started.elapsed());
    let meter = guest.meters();
    println!(
        "{}",
        json!({
            "schema":SAMPLE_SCHEMA,"kind":"setup","mode":mode,
            "guest_boot_ms":boot_ms,"prepare_ms":prepare_ms,"downloads_bytes":downloads_bytes,
            "guest_boot_rx_bytes":meter.rx_bytes,"root_disk_bytes":meter.disk,
            "lima_version":lima_version,"podman_version":podman_version,"git_version":git_version,
            "image_sha256":host.image_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "runner_image":image,
        })
    );
    Prepared { image }
}

struct Timings {
    startup: f64,
    running: f64,
    cleanup: f64,
}

fn print_container_sample(
    mode: &str,
    index: u32,
    worker: u8,
    times: Timings,
    meters: (Meter, Meter),
    result: (String, u64),
    hit: bool,
) {
    let (before, after) = meters;
    let (output_sha256, workspace_bytes) = result;
    println!(
        "{}",
        json!({
            "schema":SAMPLE_SCHEMA, "kind":"sample", "mode":mode, "index":index, "worker":worker,
            "startup_ms":times.startup, "run_ms":times.running, "cleanup_ms":times.cleanup,
            "elapsed_ms":times.startup + times.running + times.cleanup,
            "guest_cpu_ticks":after.cpu_ticks.saturating_sub(before.cpu_ticks),
            "guest_mem_avail_kib_before":before.memory_kib, "guest_mem_avail_kib_after":after.memory_kib,
            "workspace_disk_bytes_before":before.disk, "workspace_disk_bytes_after":after.disk,
            "guest_workspace_fs_used_bytes":workspace_bytes, "guest_rx_bytes":after.rx_bytes.saturating_sub(before.rx_bytes),
            "cache_hit":hit, "download_bytes":0, "output_sha256":output_sha256,
        })
    );
}

fn warm_sample(
    guest: &BenchGuest,
    token: &str,
    container: &Container,
    mode: &str,
    index: u32,
    worker: u8,
    reused: bool,
) {
    let before = guest.meters();
    let input = payload(index);
    let digest = hex_sha(&input);
    let isolation = if mode == "process" {
        WarmIsolation::Process
    } else {
        WarmIsolation::Worktree
    };
    let started = Instant::now();
    let mut verified_at = None;
    let output = guest
        .lima
        .exec_warm_assignment_checked(
            &guest.lookup,
            token,
            container,
            WarmAssignment {
                generation: u64::from(index),
                digest: &digest,
                isolation,
            },
            &input,
            long_deadline(),
            |result| {
                verified(result, &input);
                verified_at = Some(Instant::now());
                true
            },
        )
        .expect("warm assignment failed or cleanup could not be verified");
    let finished = Instant::now();
    let after = guest.meters();
    let replay = guest.lima.exec_warm_assignment(
        &guest.lookup,
        token,
        container,
        WarmAssignment {
            generation: u64::from(index),
            digest: &digest,
            isolation,
        },
        &input,
        long_deadline(),
    );
    assert!(
        replay.is_none(),
        "warm slot accepted a duplicate assignment"
    );
    let settled = verified_at.expect("output settled");
    print_container_sample(
        mode,
        index,
        worker,
        Timings {
            startup: 0.0,
            running: ms(settled.duration_since(started)),
            cleanup: ms(finished.duration_since(settled)),
        },
        (before, after),
        verified(&output, &input),
        reused,
    );
}

fn fresh_sample(guest: &BenchGuest, fixture: &Prepared, index: u32) {
    let token = format!("fresh-{index}");
    let before = guest.meters();
    let started = Instant::now();
    let container = guest
        .lima
        .start_workspace_container(&guest.lookup, &token, &fixture.image, 1, long_deadline())
        .expect("start exact fresh container");
    assert!(container.running);
    let startup = ms(started.elapsed());
    let input = payload(index);
    let started = Instant::now();
    let output = guest.lima.run_with_input(&["shell","--workdir","/tmp",&guest.id,"--","podman","exec","-i",
        "--workdir","/workspace",&container.id,"/bin/sh","-ec",
        "mkdir /workspace/home /workspace/tmp; env -i HOME=/workspace/home TMPDIR=/workspace/tmp PATH=/usr/bin:/bin /usr/local/libexec/tix-assignment unused process; rm -- /workspace/home/tix-prior-assignment; rmdir /workspace/home /workspace/tmp"],
        Some(&input),long_deadline()).expect("fresh container workload");
    let result = verified(&output, &input);
    let top = guest
        .lima
        .podman(&guest.id, &["top", &container.id, "pid"], long_deadline())
        .unwrap();
    assert!(
        std::str::from_utf8(&top)
            .unwrap()
            .lines()
            .map(str::trim)
            .eq(["PID", "1"]),
        "fresh runner left processes"
    );
    let running = ms(started.elapsed());
    let clean = Instant::now();
    guest
        .lima
        .remove_container(&guest.lookup, &token, &container, long_deadline())
        .expect("remove exact fresh container");
    assert!(
        guest
            .lima
            .inspect_container(&guest.lookup, &token, long_deadline())
            .is_none()
    );
    let cleanup = ms(clean.elapsed());
    print_container_sample(
        "container",
        index,
        1,
        Timings {
            startup,
            running,
            cleanup,
        },
        (before, guest.meters()),
        result,
        false,
    );
}

fn container_arm(host: &Host, mode: &str, start: u32, count: u32) {
    let (mut guest, boot_ms, version) = BenchGuest::new(host, start);
    let fixture = prepare(host, &guest, mode, boot_ms, &version);
    let teardown;
    if mode == "container" {
        for index in start..start + count {
            fresh_sample(&guest, &fixture, index);
        }
        teardown = Instant::now();
    } else {
        let slots = if mode == "worktree" {
            std::env::var("TIX_TEST_BENCH_SLOTS").map_or(2, |v| v.parse().unwrap())
        } else {
            1
        };
        assert!(
            (1..=2).contains(&slots),
            "worktree benchmark slots must be 1 or 2"
        );
        let launch = Instant::now();
        let runners: Vec<_> = (0..slots)
            .map(|number| {
                let token = format!("warm-{number}");
                let container = guest
                    .lima
                    .start_warm_container(
                        &guest.lookup,
                        &token,
                        &fixture.image,
                        slots,
                        long_deadline(),
                    )
                    .expect("start exact warm slot");
                assert!(container.running);
                (token, container)
            })
            .collect();
        println!(
            "{}",
            json!({"schema":SAMPLE_SCHEMA,"kind":"warmup","mode":mode,"startup_ms":ms(launch.elapsed()),"slots":slots})
        );
        let batch_start = Instant::now();
        for (round, batch) in (start..start + count)
            .collect::<Vec<_>>()
            .chunks(slots as usize)
            .enumerate()
        {
            thread::scope(|scope| {
                for (worker, &index) in batch.iter().enumerate() {
                    let (token, container) = &runners[worker];
                    let guest = &guest;
                    scope.spawn(move || {
                        warm_sample(
                            guest,
                            token,
                            container,
                            mode,
                            index,
                            worker as u8 + 1,
                            round > 0,
                        )
                    });
                }
            });
        }
        println!(
            "{}",
            json!({"schema":SAMPLE_SCHEMA,"kind":"batch","mode":mode,"elapsed_ms":ms(batch_start.elapsed()),"count":count,"slots":slots})
        );
        teardown = Instant::now();
        for (token, container) in runners {
            guest
                .lima
                .remove_container(&guest.lookup, &token, &container, long_deadline())
                .expect("remove warm slot");
        }
    }
    let raw = guest
        .lima
        .podman(&guest.id, &["ps", "-aq"], long_deadline())
        .expect("list fixture containers");
    assert!(
        std::str::from_utf8(&raw).unwrap().trim().is_empty(),
        "stranded fixture container"
    );
    let volumes = guest
        .lima
        .podman(&guest.id, &["volume", "ls", "-q"], long_deadline())
        .expect("list fixture volumes");
    assert!(
        std::str::from_utf8(&volumes).unwrap().trim().is_empty(),
        "stranded fixture volume"
    );
    guest.finish();
    println!(
        "{}",
        json!({"schema":SAMPLE_SCHEMA,"kind":"teardown","mode":mode,"cleanup_ms":ms(teardown.elapsed())})
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[ignore = "requires owned disposable Lima guests and a pinned native Debian cloud image"]
fn qualification_offline_isolation_modes() {
    let mode = std::env::var("TIX_TEST_BENCH_MODE").expect("set explicit benchmark mode");
    let start = std::env::var("TIX_TEST_BENCH_START").map_or(1, |v| v.parse().unwrap());
    let count = std::env::var("TIX_TEST_BENCH_COUNT").map_or(20, |v| v.parse().unwrap());
    assert!(
        valid_span(start, count),
        "benchmark span must lie within 1..=20"
    );
    let host = Host::open();
    match mode.as_str() {
        "vm" => {
            for index in start..start + count {
                vm_sample(&host, index);
            }
        }
        "process" | "worktree" | "container" => container_arm(&host, &mode, start, count),
        _ => panic!("unsupported benchmark mode"),
    }
}
