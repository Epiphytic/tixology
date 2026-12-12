use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

const SOURCE: &str = "mod nested { pub(super) fn member() -> u32 { 1 } }\r\n\
    /// A private function.\r\n\
    fn private() -> u32 { 2 }\r\n\
    struct Widget;\r\n\
    trait Service { type Item; fn method(&self) -> Self::Item; }\r\n\
    impl Service for Widget { type Item = u32; fn method(&self) -> u32 { private() } }\r\n\
    macro_rules! add { ($value:expr) => { $value + private() } }\r\n\
    #[cfg(feature = \"extra\")] fn extra_only() {}\r\n\
    #[cfg(not(feature = \"extra\"))] fn default_only() {}\r\n\
    pub fn run() -> u32 { let _text = \"🚀\"; add!(nested::member()) + Widget.method() }\r\n";

fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn profile(extra: bool) -> Profile {
    Profile {
        manifest: "Cargo.toml".into(),
        target: None,
        features: extra.then(|| "extra".into()).into_iter().collect(),
        no_default_features: false,
    }
}

#[test]
#[ignore = "requires the verified macOS arm64 rust-analyzer 1.96.1 via SCIP_RUST_ANALYZER"]
fn real_scip_profiles() {
    let analyzer = PathBuf::from(std::env::var_os("SCIP_RUST_ANALYZER").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&analyzer).unwrap())),
        "da425ccc65bded4f76675bc8255e8e887b3749cf2e5282ce9b624153dd16e0d2"
    );
    let sysroot = checked(Command::new("rustc").args(["--print", "sysroot"]));
    let sysroot = PathBuf::from(std::str::from_utf8(&sysroot.stdout).unwrap().trim());
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().canonicalize().unwrap();
    let root = scratch.join("source");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='scip-fixture'\nversion='0.1.0'\nedition='2024'\n[features]\nextra=[]\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), SOURCE).unwrap();
    let isolated = |exe: &Path| {
        let mut command = Command::new(exe);
        command
            .current_dir(&root)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &scratch)
            .env("CARGO_HOME", scratch.join("cargo"))
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_TARGET_DIR", scratch.join("target"))
            .env("RUSTUP_HOME", sysroot.parent().unwrap().parent().unwrap())
            .env("RUSTUP_TOOLCHAIN", sysroot.file_name().unwrap())
            .env("DYLD_LIBRARY_PATH", sysroot.join("lib"));
        command
    };
    let version = checked(isolated(&analyzer).arg("--version"));
    assert_eq!(
        std::str::from_utf8(&version.stdout).unwrap().trim(),
        "rust-analyzer 1.96.1 (31fca3ad 2026-06-26)"
    );
    let cargo = sysroot.join("bin/cargo");
    checked(isolated(&cargo).args(["generate-lockfile", "--offline"]));
    for extra in [false, true] {
        let profile = profile(extra);
        let config = scratch.join("profile.json");
        fs::write(
            &config,
            serde_json::json!({
                "cargo": {"features": profile.features, "extraArgs": ["--locked", "--offline"]}
            })
            .to_string(),
        )
        .unwrap();
        let scip = scratch.join("index.scip");
        checked(
            isolated(&analyzer)
                .args(["scip", ".", "--exclude-vendored-libraries", "--config-path"])
                .arg(&config)
                .arg("--output")
                .arg(&scip),
        );
        let capture = decode(profile.clone(), &fs::read(scip).unwrap(), |path| {
            fs::read(root.join(path)).ok()
        })
        .unwrap();
        assert!(
            capture
                .issues
                .iter()
                .all(|issue| issue.kind == IssueKind::NonEnclosingRange),
            "{:?}",
            capture.issues
        );
        assert_eq!(capture.profile, profile);
        let doc = capture
            .documents
            .iter()
            .find(|doc| doc.path == "src/lib.rs")
            .expect("missing fixture document");
        let named = |name: &str, role| {
            doc.occurrences
                .iter()
                .find(|o| o.role == role && &SOURCE[o.span.bytes.clone()] == name)
        };
        for name in ["private", "method", "nested", "Item", "add"] {
            assert!(named(name, Role::Definition).is_some(), "missing {name}");
        }
        for (name, present) in [("extra_only", extra), ("default_only", !extra)] {
            assert_eq!(named(name, Role::Definition).is_some(), present);
        }
        let private = named("private", Role::Definition).unwrap();
        let info = doc
            .symbols
            .iter()
            .find(|info| info.id == private.symbol)
            .unwrap();
        assert!(
            info.signature
                .as_ref()
                .is_some_and(|sig| sig.contains("fn private()"))
        );
        assert!(
            info.documentation
                .iter()
                .any(|doc| doc.contains("A private function."))
        );
        let call = named("member", Role::Reference).unwrap();
        assert_eq!(call.span.coordinates.start.line, 10);
        assert!(!call.symbol.is_empty());
        assert!(
            doc.occurrences
                .iter()
                .any(|o| o.role == Role::Reference && &SOURCE[o.span.bytes.clone()] == "method")
        );
    }
}

#[test]
fn reads_cargo_packages_and_target_requirements() {
    let metadata = br#"{
      "workspace_members":["test 0.1"],
      "packages":[
        {"id":"test 0.1","name":"test","manifest_path":"/repo/Cargo.toml",
          "features":{"workflow-role-preview":[]},
          "targets":[{"name":"integration","kind":["test"],"src_path":"/repo/tests/check.rs",
                      "required-features":["workflow-role-preview"]}]},
        {"id":"external","name":"other","manifest_path":"/other/Cargo.toml","features":{},"targets":[]}
      ]}"#;
    let packages = cargo_inventory(Path::new("/repo"), metadata).unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].manifest, "Cargo.toml");
    assert_eq!(packages[0].features, ["workflow-role-preview"]);
    assert_eq!(packages[0].targets[0].src_path, "tests/check.rs");
    assert_eq!(
        packages[0].targets[0].required_features,
        ["workflow-role-preview"]
    );
    assert_eq!(REPOSITORY_MANIFESTS.len(), 10);
    assert!(repository_profiles().iter().any(|p| {
        p.manifest == "crates/worker/Cargo.toml"
            && p.features == ["workflow-role-preview"]
            && p.target.as_deref() == Some("wasm32-unknown-unknown")
    }));
}

#[test]
#[ignore = "requires the repository checkout and offline Cargo metadata"]
fn repository_cargo_profiles() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    for profile in repository_profiles() {
        let metadata = checked(
            Command::new("cargo")
                .current_dir(&root)
                .args(profile.metadata_args())
                .arg("--offline"),
        );
        let packages = cargo_inventory(&root, &metadata.stdout).unwrap();
        let package = packages
            .iter()
            .find(|p| p.manifest == profile.manifest)
            .unwrap();
        assert!(!package.targets.is_empty(), "{profile:?}");
        for feature in &profile.features {
            assert!(package.features.contains(feature), "{profile:?}");
        }
    }
}

#[test]
fn validates_encoded_ranges_and_rejects_bad_sources() {
    let mut docs = Vec::new();
    for (encoding, start) in [(1, 4), (2, 2), (3, 1)] {
        let legacy = |range| OccurrenceWire {
            range,
            ..Default::default()
        };
        docs.push(DocumentWire {
            path: format!("src/{encoding}.rs"),
            encoding,
            occurrences: vec![
                OccurrenceWire {
                    range: vec![-1],
                    single: Some(SingleLineWire {
                        line: 0,
                        start,
                        end: start + 1,
                    }),
                    enclosing_range: vec![0, 0, 1, 1],
                    symbol: "fixture".into(),
                    ..Default::default()
                },
                legacy(vec![0, 0, 0]),
                legacy(vec![0, 1, 1]),
                legacy(vec![0, 0, 99]),
            ],
            ..Default::default()
        });
    }
    for (path, encoding) in [
        ("../escape", 1),
        ("missing", 1),
        ("invalid", 1),
        ("unknown", 0),
    ] {
        docs.push(DocumentWire {
            path: path.into(),
            encoding,
            ..Default::default()
        });
    }
    let wire = IndexWire {
        documents: docs,
        ..Default::default()
    }
    .encode_to_vec();
    let result = decode(profile(false), &wire, |path| match path {
        "invalid" => Some(vec![0xff]),
        "missing" => None,
        path if path.starts_with("src/") => Some("🚀x\r\nz".as_bytes().to_vec()),
        _ => panic!("unexpected source request"),
    })
    .unwrap();
    assert_eq!(result.documents.len(), 3);
    for doc in &result.documents {
        let reference = &doc.occurrences[0];
        assert_eq!(reference.span.bytes, 4..5);
        assert_eq!(reference.span.coordinates.start.column, 2);
        assert_eq!(reference.enclosing.as_ref().unwrap().bytes, 0..8);
        assert_eq!(doc.occurrences[1].role, Role::Unresolved);
    }
    assert_eq!(result.issues.len(), 9);
    for kind in [
        IssueKind::InvalidPath,
        IssueKind::MissingSource,
        IssueKind::InvalidUtf8,
        IssueKind::UnsupportedEncoding(0),
    ] {
        assert!(result.issues.iter().any(|issue| issue.kind == kind));
    }
    assert!(matches!(
        result.issues[0].kind,
        IssueKind::SourceRange(SourceRangeError::NotCharBoundary { .. })
    ));
}
