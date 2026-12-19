use std::{env, time::UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::{Fixture, Output, Path, fs};

#[derive(Clone, Copy)]
enum MetadataKey {
    Birth(u128),
    DeviceInode {
        device: u64,
        inode: u64,
    },
    #[cfg(not(unix))]
    PathOnly,
}

#[derive(Clone, Copy, Debug)]
enum MetadataMode {
    Birth,
    DeviceInode,
    #[cfg(not(unix))]
    PathOnly,
}

impl MetadataKey {
    fn from_directory(path: &Path) -> Self {
        let metadata = fs::metadata(path).expect("fixture metadata directory is readable");
        if let Ok(created) = metadata.created() {
            return Self::Birth(
                created
                    .duration_since(UNIX_EPOCH)
                    .expect("fixture metadata is recent")
                    .as_nanos(),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self::DeviceInode {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        }
        #[cfg(not(unix))]
        Self::PathOnly
    }

    fn mode(self) -> MetadataMode {
        match self {
            Self::Birth(_) => MetadataMode::Birth,
            Self::DeviceInode { .. } => MetadataMode::DeviceInode,
            #[cfg(not(unix))]
            Self::PathOnly => MetadataMode::PathOnly,
        }
    }
}

/// Mirrors the enrollment digest for fixture generation and equality evidence.
/// This digest and its inputs must never enter the assertion diagnostic.
fn digest(scope: &str, git_dir: &Path, root: Option<&Path>, metadata: MetadataKey) -> [u8; 32] {
    binding_digest(scope, git_dir, root, metadata, None)
}

fn binding_digest(
    scope: &str,
    git_dir: &Path,
    root: Option<&Path>,
    metadata: MetadataKey,
    generation: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(scope);
    digest.update(b"\0");
    digest.update(git_dir.as_os_str().as_encoded_bytes());
    match metadata {
        MetadataKey::Birth(nanos) => {
            digest.update(b"\0birth\0");
            digest.update(nanos.to_be_bytes());
        }
        MetadataKey::DeviceInode { device, inode } => {
            digest.update(b"\0inode\0");
            digest.update(device.to_be_bytes());
            digest.update(inode.to_be_bytes());
        }
        #[cfg(not(unix))]
        MetadataKey::PathOnly => {}
    }
    if let Some(root) = root {
        digest.update(b"\0");
        digest.update(root.as_os_str().as_encoded_bytes());
    }
    if let Some(generation) = generation {
        digest.update(b"\0enrollment-v1\0");
        digest.update(generation);
    }
    digest.finalize().into()
}

pub(super) struct ScopeIdentity {
    pub(super) digest: [u8; 32],
    mode: MetadataMode,
}

pub(super) fn identify(scope: &str, git_dir: &Path, top: &Path) -> ScopeIdentity {
    let git_dir = fs::canonicalize(git_dir).expect("fixture Git directory is present");
    let root =
        (scope == "worktree").then(|| fs::canonicalize(top).expect("fixture checkout is present"));
    let metadata = MetadataKey::from_directory(&git_dir);
    ScopeIdentity {
        digest: digest(scope, &git_dir, root.as_deref(), metadata),
        mode: metadata.mode(),
    }
}

/// Create an external test binding for a live checkout, supplying the private
/// generation only on filesystems where the CLI cannot observe birth time.
pub(super) fn enrollment_identity(
    scope: &str,
    git_dir: &Path,
    top: &Path,
) -> ([u8; 32], ScopeIdentity) {
    let identity = identify(scope, git_dir, top);
    if scope != "worktree" || matches!(identity.mode, MetadataMode::Birth) {
        return (identity.digest, identity);
    }
    let git_dir = fs::canonicalize(git_dir).unwrap();
    let root = fs::canonicalize(top).unwrap();
    let marker = git_dir.join("tixology-worktree-enrollment");
    if !marker.exists() {
        let mut generation = [0; 32];
        getrandom::fill(&mut generation).unwrap();
        fs::write(&marker, format!("v1:{}\n", hex::encode(generation))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let text = fs::read_to_string(&marker).unwrap();
    let mut generation = [0; 32];
    hex::decode_to_slice(
        text.strip_prefix("v1:").unwrap().trim_end_matches('\n'),
        &mut generation,
    )
    .unwrap();
    (
        binding_digest(
            scope,
            &git_dir,
            Some(&root),
            MetadataKey::from_directory(&git_dir),
            Some(&generation),
        ),
        identity,
    )
}

#[derive(Clone, Copy, Debug)]
enum CommandKind {
    Workspace,
    Pubkey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Diagnostic {
    Unconfigured,
    NoBinding,
    InvalidGitRegistration,
    UnresolvedGit,
    InheritedCredentials,
    SigningProfileError,
    UnexpectedOutput,
    Success,
    Other,
}

fn classify(output: &Output) -> Diagnostic {
    if output.status.success() {
        return Diagnostic::Success;
    }
    if !output.stdout.is_empty() {
        return Diagnostic::UnexpectedOutput;
    }
    output.stderr.split(|byte| *byte == b'\n').find_map(|line| {
        let line = line.strip_prefix(b"tix: ").or_else(|| line.strip_prefix(b"tixology: ")).unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        match line {
            b"unconfigured linked worktree; run tix init --worktree or select a scoped identity" => Some(Diagnostic::Unconfigured),
            b"no Tixology worktree binding" => Some(Diagnostic::NoBinding),
            b"Git worktree registration does not match this checkout" => Some(Diagnostic::InvalidGitRegistration),
            b"could not resolve Git checkout metadata"
                | b"Git did not report the checkout and metadata paths"
                | b"Git reported a worktree root outside the current checkout" => Some(Diagnostic::UnresolvedGit),
            b"inherited credentials conflict with the configured Git scope" => Some(Diagnostic::InheritedCredentials),
            line if line.starts_with(b"signing profile ") => Some(Diagnostic::SigningProfileError),
            _ => None,
        }
    }).unwrap_or(Diagnostic::Other)
}

/// All fields are either numeric, Boolean, or statically defined variants.
#[derive(Debug)]
struct Evidence {
    command: CommandKind,
    exit_code: Option<i32>,
    diagnostic: Diagnostic,
    metadata_mode: MetadataMode,
    digest_repeated: bool,
}

impl Evidence {
    fn from_output(
        output: &Output,
        command: CommandKind,
        metadata_mode: MetadataMode,
        digest_repeated: bool,
    ) -> Self {
        Self {
            command,
            exit_code: output.status.code(),
            diagnostic: classify(output),
            metadata_mode,
            digest_repeated,
        }
    }
}

fn require_denied(evidence: Evidence, expected: Diagnostic) {
    assert!(
        evidence.exit_code == Some(2) && evidence.diagnostic == expected,
        "recreated worktree must be denied: command={:?} exit_code: {:?}, diagnostic: {:?}, metadata_mode: {:?}, digest_repeated: {}",
        evidence.command,
        evidence.exit_code,
        evidence.diagnostic,
        evidence.metadata_mode,
        evidence.digest_repeated
    );
}

fn isolated_output(fixture: &Fixture, args: &[&str]) -> Output {
    fixture
        .command(&fixture.linked, args)
        .env_clear()
        .env(
            "PATH",
            env::var_os("PATH").expect("fixture requires Git on PATH"),
        )
        .env("HOME", &fixture.root)
        .env("XDG_CONFIG_HOME", &fixture.root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .output()
        .expect("fixture CLI process started")
}

pub(super) fn assert_new_enrollment_required() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    let before = fixture.bind(
        "worktree",
        &common.join("worktrees/linked"),
        &fixture.linked,
        "fixture-worker",
    );
    let linked = fixture.linked.to_str().expect("fixture checkout is UTF-8");
    fixture.git(&["worktree", "remove", linked]);
    fixture.git(&["worktree", "add", "--detach", linked]);
    fs::create_dir_all(fixture.linked.join("nested/src")).unwrap();
    let git_dir = fixture.git(&["-C", linked, "rev-parse", "--absolute-git-dir"]);
    let after = identify(
        "worktree",
        Path::new(git_dir.trim_end_matches('\n')),
        &fixture.linked,
    );
    let repeated = before.digest == after.digest;

    // The workspace probe reads only local registration metadata. If the
    // previous binding resurfaced, fail before a signer could be accessed.
    let probe = isolated_output(&fixture, &["credentials", "workspace"]);
    require_denied(
        Evidence::from_output(&probe, CommandKind::Workspace, after.mode, repeated),
        Diagnostic::NoBinding,
    );
    let output = isolated_output(&fixture, &["pubkey"]);
    require_denied(
        Evidence::from_output(&output, CommandKind::Pubkey, after.mode, repeated),
        Diagnostic::Unconfigured,
    );
}

#[test]
fn synthetic_repeated_metadata_recreates_the_effective_digest() {
    let metadata = MetadataKey::DeviceInode {
        device: 42,
        inode: 12,
    };
    let identify = |metadata| {
        digest(
            "worktree",
            Path::new("/synthetic/gitdir"),
            Some(Path::new("/synthetic/checkout")),
            metadata,
        )
    };
    let first = identify(metadata);
    assert!(first == identify(metadata));
    assert!(
        first
            != identify(MetadataKey::DeviceInode {
                device: 42,
                inode: 13
            })
    );
    assert!(first != identify(MetadataKey::Birth(12)));
}

#[cfg(unix)]
#[test]
fn rejected_recreation_panic_does_not_emit_canaries() {
    use std::os::unix::process::ExitStatusExt;

    for (stdout, stderr, diagnostic) in [
        (
            b"stdout-canary".as_slice(),
            b"tix: secret-key-canary in /fixture/path-canary env-canary".as_slice(),
            Diagnostic::UnexpectedOutput,
        ),
        (
            b"".as_slice(),
            b"tix: secret-key-canary in /fixture/path-canary env-canary".as_slice(),
            Diagnostic::Other,
        ),
        (
            b"".as_slice(),
            b"tix: signing profile profile-canary: /fixture/path-canary env-canary".as_slice(),
            Diagnostic::SigningProfileError,
        ),
    ] {
        let output = Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        };
        let evidence = Evidence::from_output(
            &output,
            CommandKind::Pubkey,
            MetadataMode::DeviceInode,
            true,
        );
        assert_eq!(evidence.diagnostic, diagnostic);
        let panic = std::panic::catch_unwind(|| require_denied(evidence, Diagnostic::Unconfigured))
            .expect_err("unexpected result must fail the fail-closed assertion");
        let panic = panic.downcast::<String>().unwrap();
        assert!(panic.contains("exit_code: Some(1)"));
        assert!(panic.contains(&format!("diagnostic: {diagnostic:?}")));
        assert!(panic.contains("metadata_mode: DeviceInode"));
        assert!(panic.contains("digest_repeated: true"));
        for canary in [
            "stdout-canary",
            "secret-key-canary",
            "path-canary",
            "env-canary",
            "profile-canary",
        ] {
            assert!(!panic.contains(canary), "injected output escaped redaction");
        }
    }
}
