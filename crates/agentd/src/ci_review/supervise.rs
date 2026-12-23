use std::{
    cell::{Cell, RefCell},
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::ExitStatus,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    ci_listener::{self, SignedAssignment},
    files::Root,
};

use super::{
    Approved, Attempt, Credential, Decision, Error, Input, Lease, Observed, PublicEvent, Result,
    TestEvidence, Verdict, canonical, hex, run_with_status, uid,
};

const MAX_INPUT: u64 = 4 * 1024 * 1024;
const ARCHIVE_BUDGET_MS: u64 = 5_000;
const LIVE_TTL_MS: u64 = 10_000;
const LIVE_POLL: Duration = Duration::from_millis(100);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch<'a> {
    signed: SignedAssignment,
    #[serde(borrow)]
    approved: Approval<'a>,
    #[serde(borrow)]
    credential: NativeCredential<'a>,
    input: ReviewInput,
    admitted_tests: Vec<AdmittedTest>,
    journal: PathBuf,
    live_state: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval<'a> {
    author_npub: &'a str,
    reviewer_npub: &'a str,
    author_account: &'a str,
    reviewer_account: &'a str,
    head: &'a str,
    base: &'a str,
    attempt: u32,
    native_executable: PathBuf,
    executable_sha256: &'a str,
    test_evidence_sha256: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeCredential<'a> {
    account: &'a str,
    oauth_token: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewInput {
    request: String,
    diff: String,
    instructions: String,
    test_evidence: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdmittedTest {
    check_id: String,
    head: String,
    tree: String,
    manifest_sha256: String,
    receipt_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveState {
    run_id: String,
    request_sha256: String,
    check_id: String,
    attempt: u32,
    generation: u64,
    head: String,
    base: String,
    state: State,
    valid_until_ms: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Current,
    Stale,
    Cancelled,
}

#[derive(Serialize)]
struct Terminal {
    kind: &'static str,
    result_code: &'static str,
    observed: Option<Observed>,
    decision: Option<Decision>,
    exit_code: Option<i32>,
    signal: Option<String>,
    started_at_ms: u64,
    stopped_at_ms: u64,
}

pub(crate) fn entry(root: &Root) -> crate::Result<()> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read private review input")?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err("invalid private review input".into());
    }
    let launch: Launch<'_> =
        serde_json::from_slice(&bytes).map_err(|_| "invalid private review input")?;
    ci_listener::verify_review_assignment(root, &launch.signed)
        .map_err(|_| "invalid review reservation")?;
    let mut out = io::stdout().lock();
    let terminal = supervise(root, &launch, &mut out)?;
    send(&mut out, &terminal)?;
    Ok(())
}

fn verify_tests(input: &str, refs: &[AdmittedTest]) -> Result<()> {
    let evidence = canonical(input.as_bytes(), 64 * 1024)?;
    let evidence: TestEvidence = serde_json::from_value(evidence).map_err(|_| Error::Scope)?;
    if evidence.checks.len() != refs.len() || !(1..=32).contains(&refs.len()) {
        return Err(Error::Scope);
    }
    let mut ids = std::collections::BTreeSet::new();
    for reference in refs {
        if !super::identifier(&reference.check_id)
            || !hex(&reference.head, 40)
            || !hex(&reference.tree, 40)
            || !ids.insert(&reference.check_id)
            || reference.head != evidence.head
            || reference.tree != evidence.tree
            || !hex(&reference.receipt_sha256, 64)
            || !hex(&reference.manifest_sha256, 64)
            || !evidence.checks.iter().any(|check| {
                check.check_id == reference.check_id
                    && check.outcome == "passed"
                    && check.manifest_sha256 == reference.manifest_sha256
            })
        {
            return Err(Error::Scope);
        }
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| duration.as_millis().try_into().ok())
        .unwrap_or(u64::MAX)
}

fn send(output: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *output, value)?;
    output.write_all(b"\n")?;
    output.flush()
}

fn read_live(path: &Path) -> Option<LiveState> {
    if !path.is_absolute() {
        return None;
    }
    read_live_file(|| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    })
}

fn read_live_file(mut open: impl FnMut() -> io::Result<std::fs::File>) -> Option<LiveState> {
    for retry in [true, false] {
        let mut file = open().ok()?.take(4097);
        let metadata = file.get_ref().metadata().ok()?;
        if !metadata.is_file() || metadata.uid() != uid() || metadata.mode() & 0o7777 != 0o600 {
            return None;
        }
        match metadata.nlink() {
            1 => {}
            // Atomic replacement can unlink this inode between open and fstat.
            0 if retry => continue,
            _ => return None,
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        if bytes.len() > 4096 {
            return None;
        }
        return serde_json::from_slice(&bytes).ok();
    }
    None
}

#[derive(Default)]
struct LeasePoll {
    cached: Option<(Instant, LiveState)>,
}

impl LeasePoll {
    fn check(&mut self, attempt: &Attempt, refresh: impl FnOnce() -> Option<LiveState>) -> Lease {
        let now = now_ms();
        if self.cached.as_ref().is_none_or(|(loaded, live)| {
            loaded.elapsed() >= LIVE_POLL || now >= live.valid_until_ms
        }) {
            self.cached = refresh().map(|live| (Instant::now(), live));
        }
        let Some((_, live)) = &self.cached else {
            return Lease::Stale;
        };
        if live.run_id != attempt.run_id
            || live.request_sha256 != attempt.request_sha256
            || live.check_id != attempt.check_id
            || live.attempt != attempt.number
            || live.generation != attempt.generation
            || live.head != attempt.head
            || live.base != attempt.base
            || !(now < live.valid_until_ms
                && live.valid_until_ms <= now.saturating_add(LIVE_TTL_MS))
        {
            return Lease::Stale;
        }
        match live.state {
            State::Current => Lease::Current,
            State::Stale => Lease::Stale,
            State::Cancelled => Lease::Cancelled,
        }
    }
}

fn supervise(root: &Root, launch: &Launch<'_>, out: &mut impl Write) -> crate::Result<Terminal> {
    verify_tests(&launch.input.test_evidence, &launch.admitted_tests)?;
    let assignment = &launch.signed.assignment;
    let mut review_lease = assignment.clone();
    review_lease.expires_at = review_lease.expires_at.saturating_sub(ARCHIVE_BUDGET_MS);
    let approved = &launch.approved;
    let mut start = now_ms();
    let mut status = None;
    let mut observed = None;
    let mut poll = LeasePoll::default();
    let output = RefCell::new(out);
    let broken = Cell::new(false);
    for test in &launch.admitted_tests {
        send(
            &mut *output.borrow_mut(),
            &json!({"kind":"verified_test","reference":test}),
        )?;
    }
    let reviewed = run_with_status(
        &review_lease,
        &Approved {
            author_npub: approved.author_npub,
            reviewer_npub: approved.reviewer_npub,
            author_account: approved.author_account,
            reviewer_account: approved.reviewer_account,
            head: approved.head,
            base: approved.base,
            attempt: approved.attempt,
            native_executable: &approved.native_executable,
            executable_sha256: approved.executable_sha256,
            test_evidence_sha256: approved.test_evidence_sha256,
        },
        &Credential {
            account: launch.credential.account,
            oauth_token: launch.credential.oauth_token,
        },
        &Input {
            request: launch.input.request.as_bytes(),
            diff: launch.input.diff.as_bytes(),
            instructions: &launch.input.instructions,
            test_evidence: launch.input.test_evidence.as_bytes(),
        },
        &launch.journal,
        |attempt| {
            if broken.get() || output_disconnected() {
                return Lease::Cancelled;
            }
            poll.check(attempt, || {
                ci_listener::reservation_is_current(root.path(), assignment)
                    .ok()
                    .filter(|valid| *valid)?;
                read_live(&launch.live_state)
            })
        },
        |event| {
            match &event {
                PublicEvent::Started { .. } => start = now_ms(),
                PublicEvent::Observed { identity } => observed = Some((*identity).clone()),
                PublicEvent::Completed { .. } => {}
            }
            if send(&mut *output.borrow_mut(), &event).is_err() {
                broken.set(true);
            }
        },
        &mut status,
    );
    if broken.get() {
        return Err("review event output unavailable".into());
    }
    let exit_code = status.as_ref().and_then(ExitStatus::code);
    let signal = status
        .as_ref()
        .and_then(ExitStatusExt::signal)
        .map(signal_name);
    let (result_code, decision) = match reviewed {
        Ok(result) => (
            if result.decision.verdict == Verdict::Approved {
                "passed"
            } else {
                "failed"
            },
            Some(result.decision),
        ),
        Err(error) => {
            let (result, code) = match error {
                Error::Scope => ("infrastructure_error", "invalid_scope"),
                Error::Stale => ("infrastructure_error", "stale_reservation"),
                Error::Cancelled => ("cancelled", "cancelled"),
                Error::Timeout => ("timeout", "review_deadline"),
                Error::Duplicate => ("infrastructure_error", "duplicate_attempt"),
                Error::Unsupported => ("infrastructure_error", "unsupported_harness"),
                Error::Process => ("infrastructure_error", "native_process_failed"),
                Error::Output => ("infrastructure_error", "invalid_native_output"),
            };
            send(
                &mut *output.borrow_mut(),
                &json!({
                    "kind":"diagnostic","code":code,"exit_code":exit_code,"signal":signal
                }),
            )?;
            (result, None)
        }
    };
    Ok(Terminal {
        kind: "outcome",
        result_code,
        observed,
        decision,
        exit_code,
        signal,
        started_at_ms: start,
        stopped_at_ms: now_ms(),
    })
}

fn output_disconnected() -> bool {
    let mut stdout = libc::pollfd {
        fd: libc::STDOUT_FILENO,
        events: 0,
        revents: 0,
    };
    // SAFETY: one initialized descriptor, no waiting, and no retained pointer.
    unsafe { libc::poll(&mut stdout, 1, 0) };
    stdout.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

fn signal_name(signal: i32) -> String {
    match signal {
        libc::SIGKILL => "SIGKILL".into(),
        libc::SIGTERM => "SIGTERM".into(),
        libc::SIGINT => "SIGINT".into(),
        libc::SIGABRT => "SIGABRT".into(),
        libc::SIGSEGV => "SIGSEGV".into(),
        _ => format!("signal-{signal}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt() -> Attempt {
        Attempt {
            run_id: "fixture".into(),
            request_sha256: "a".repeat(64),
            check_id: "review".into(),
            number: 1,
            generation: 2,
            head: "b".repeat(40),
            base: "c".repeat(40),
        }
    }

    fn live(attempt: &Attempt, state: State) -> LiveState {
        LiveState {
            run_id: attempt.run_id.clone(),
            request_sha256: attempt.request_sha256.clone(),
            check_id: attempt.check_id.clone(),
            attempt: attempt.number,
            generation: attempt.generation,
            head: attempt.head.clone(),
            base: attempt.base.clone(),
            state,
            valid_until_ms: now_ms() + 1000,
        }
    }

    #[test]
    fn expensive_liveness_reads_are_throttled_and_cancel_and_expiry_fail_closed() {
        let attempt = attempt();
        let mut poll = LeasePoll::default();
        assert_eq!(
            poll.check(&attempt, || Some(live(&attempt, State::Current))),
            Lease::Current
        );
        assert_eq!(
            poll.check(&attempt, || panic!(
                "refreshed a current snapshot too early"
            )),
            Lease::Current
        );
        poll.cached.as_mut().unwrap().0 = Instant::now() - LIVE_POLL;
        assert_eq!(
            poll.check(&attempt, || Some(live(&attempt, State::Cancelled))),
            Lease::Cancelled
        );
        poll.cached.as_mut().unwrap().1.valid_until_ms = now_ms();
        assert_eq!(poll.check(&attempt, || None), Lease::Stale);
        let mut substituted = live(&attempt, State::Current);
        substituted.attempt += 1;
        assert_eq!(poll.check(&attempt, || Some(substituted)), Lease::Stale);
    }

    #[test]
    fn retries_only_the_unlinked_descriptor_from_atomic_replacement() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.json");
        let replacement = dir.path().join("replacement.json");
        let snapshot = |state| {
            json!({"run_id":"fixture","request_sha256":"a".repeat(64),"check_id":"review",
                "attempt":1,"generation":2,"head":"b".repeat(40),"base":"c".repeat(40),
                "state":state,"valid_until_ms":now_ms()+1000})
            .to_string()
        };
        for (file, state) in [(&path, "stale"), (&replacement, "cancelled")] {
            std::fs::write(file, snapshot(state)).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut reads = 0;
        let current = read_live_file(|| {
            reads += 1;
            let file = std::fs::File::open(&path)?;
            if reads == 1 {
                std::fs::rename(&replacement, &path)?;
                assert_eq!(file.metadata()?.nlink(), 0);
            }
            Ok(file)
        });
        assert!(matches!(current.unwrap().state, State::Cancelled));
        assert_eq!(reads, 2);

        std::fs::hard_link(&path, &replacement).unwrap();
        reads = 0;
        assert!(
            read_live_file(|| {
                reads += 1;
                std::fs::File::open(&path)
            })
            .is_none()
        );
        assert_eq!(reads, 1);

        std::fs::remove_file(&replacement).unwrap();
        reads = 0;
        assert!(
            read_live_file(|| {
                reads += 1;
                std::fs::write(&path, snapshot("current"))?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                let file = std::fs::File::open(&path)?;
                std::fs::remove_file(&path)?;
                Ok(file)
            })
            .is_none()
        );
        assert_eq!(reads, 2);

        reads = 0;
        assert!(
            read_live_file(|| {
                reads += 1;
                std::fs::write(&path, snapshot("current"))?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
                let file = std::fs::File::open(&path)?;
                std::fs::remove_file(&path)?;
                Ok(file)
            })
            .is_none()
        );
        assert_eq!(reads, 1);
    }

    #[test]
    fn independently_admitted_test_reference_cannot_be_substituted() {
        let head = "a".repeat(40);
        let tree = "b".repeat(40);
        let manifest = "c".repeat(64);
        let evidence = json!({"head":head,"tree":tree,"checks":[
            {"check_id":"unit","outcome":"passed","manifest_sha256":manifest}
        ]})
        .to_string();
        let mut refs = [AdmittedTest {
            check_id: "unit".into(),
            head,
            tree,
            manifest_sha256: manifest,
            receipt_sha256: "d".repeat(64),
        }];
        assert!(verify_tests(&evidence, &refs).is_ok());
        refs[0].manifest_sha256 = "e".repeat(64);
        assert_eq!(verify_tests(&evidence, &refs), Err(Error::Scope));
    }
}
