//! Native Rust parity tests for `release_statement` (ported from
//! `.devcontainer/tix-ci/release/test_statement.py`), `release_bundle`
//! (replacing `.github/scripts/bundle_codex_release.py`), and the positive
//! production repository allowlist in `assert_publication_target`.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::Command,
};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tixology_ci_ops::{
    process::{python_compact_ascii_json, sha256_hex},
    release_bundle::{CODEX_VERSIONS, build_plugin_bundle},
    release_publish::{
        BUILD_ASSETS, PRODUCTION_REPOSITORY, PRODUCTION_REPOSITORY_ID, assert_publication_target,
        bundle_plugin,
    },
    release_statement::{
        PRIVATE_EXPORT_ROLE, PRIVATE_EXPORT_TYPE, STATEMENT_TYPE, export_statement,
        inspect_statement_dir,
    },
};

const TAG: &str = "v12.3.4";
const HEAD: &str = "ffffffffffffffffffffffffffffffffffffffff";
const PRIVATE: &[u8] =
    br#"{"person":"CANARY@example.org","machine":"10.1.2.3","records":["/home/CANARY"]}"#;

fn encode(v: &Value) -> Vec<u8> {
    python_compact_ascii_json(v).unwrap().into_bytes()
}

fn put_private(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

struct StatementFixture {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    assets: std::path::PathBuf,
    archive: std::path::PathBuf,
    out: std::path::PathBuf,
    public: std::path::PathBuf,
    pin: std::path::PathBuf,
    issuer_pub: std::path::PathBuf,
    key: std::path::PathBuf,
    issuer_sk: SigningKey,
    release_sk: SigningKey,
    release_pk: [u8; 32],
    statement: Value,
}

impl StatementFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let assets = root.join("assets");
        let archive = root.join("archive");
        let out = root.join("out");
        let public = out.join("statement.json");
        fs::create_dir(&assets).unwrap();
        fs::create_dir(&archive).unwrap();
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();

        let mut digests = serde_json::Map::new();
        for name in BUILD_ASSETS {
            put_private(&assets.join(name), name.as_bytes());
            digests.insert(name.to_owned(), Value::String(sha256_hex(name.as_bytes())));
        }
        let issuer_sk = SigningKey::from_bytes(&[0x11; 32]);
        let release_sk = SigningKey::from_bytes(&[0x22; 32]);
        let release_pk = release_sk.verifying_key().to_bytes();

        let key = root.join("key");
        let issuer_pub = root.join("issuer");
        let pin = root.join("pin");
        put_private(&key, release_sk.as_bytes());
        put_private(&issuer_pub, &issuer_sk.verifying_key().to_bytes());
        put_private(&pin, &release_pk);
        put_private(&archive.join("original"), PRIVATE);

        let statement = json!({
            "type": STATEMENT_TYPE,
            "repository": "Epiphytic/tixology",
            "tag": TAG,
            "commit": HEAD,
            "sha256": Value::Object(digests),
        });
        let fx = Self {
            _tmp: tmp,
            root,
            assets,
            archive,
            out,
            public,
            pin,
            issuer_pub,
            key,
            issuer_sk,
            release_sk,
            release_pk,
            statement,
        };
        fx.approve(&[]);
        fx
    }

    fn approve(&self, overrides: &[(&str, Value)]) {
        let mut receipt = json!({
            "type": PRIVATE_EXPORT_TYPE,
            "statement": self.statement,
            "original_sha256": sha256_hex(PRIVATE),
            "role": PRIVATE_EXPORT_ROLE,
            "release_key_sha256": sha256_hex(&self.release_pk),
        });
        let obj = receipt.as_object_mut().unwrap();
        for (k, v) in overrides {
            obj.insert((*k).to_owned(), v.clone());
        }
        let sig = self.issuer_sk.sign(&encode(&receipt));
        put_private(&self.archive.join("approval.sig"), &sig.to_bytes());
    }

    fn export(&self, repository: &str) -> Result<Value, String> {
        export_statement(
            TAG,
            HEAD,
            repository,
            &self.assets,
            &self.pin,
            &self.out,
            &self.archive,
            &self.issuer_pub,
            &self.key,
        )
        .map_err(|e| e.message)
    }

    fn verify(&self, tag: &str, repository: &str) -> Result<Vec<u8>, String> {
        inspect_statement_dir(&self.out, tag, HEAD, repository, &self.assets, &self.pin)
            .map_err(|e| e.message)
    }
}

#[test]
fn positive_production_allowlist_and_shadow_isolation() {
    assert!(
        assert_publication_target(
            PRODUCTION_REPOSITORY,
            PRODUCTION_REPOSITORY_ID,
            "production"
        )
        .is_ok()
    );
    assert!(
        assert_publication_target("Epiphytic/tixology", PRODUCTION_REPOSITORY_ID, "production")
            .is_ok()
    );
    assert!(
        assert_publication_target("evil/tixology", PRODUCTION_REPOSITORY_ID, "production").is_err()
    );
    assert!(assert_publication_target("epiphytic/tixology", 99, "production").is_err());
    assert!(assert_publication_target("other/repo", 99, "production").is_err());

    assert!(assert_publication_target("epiphytic/tixology", 99, "shadow").is_err());
    assert!(assert_publication_target("disp/repo", PRODUCTION_REPOSITORY_ID, "shadow").is_err());
    assert!(assert_publication_target("disp/repo", 99, "shadow").is_ok());
}

#[test]
fn statement_disposable_repository_isolation() {
    let mut fx = StatementFixture::new();
    let disposable = "disposable-org/tixology-rehearsal";
    fx.statement["repository"] = json!(disposable);
    fx.approve(&[]);
    fx.export(disposable).unwrap();
    let raw = fs::read(&fx.public).unwrap();
    let env: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(env["statement"]["repository"], disposable);
    fx.verify(TAG, disposable).unwrap();
    assert!(fx.verify(TAG, "Epiphytic/tixology").is_err());
    assert!(fx.verify(TAG, "other-org/tixology-rehearsal").is_err());
}

#[test]
fn statement_independent_verification_and_idempotent_retry() {
    let fx = StatementFixture::new();
    fx.export("Epiphytic/tixology").unwrap();
    let data = fs::read(&fx.public).unwrap();
    let env: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(env["statement"], fx.statement);
    assert_eq!(data, encode(&env));
    let text = String::from_utf8(data.clone()).unwrap();
    for leak in [
        "CANARY",
        "10.1.2.3",
        &sha256_hex(PRIVATE),
        &hex::encode(fx.release_pk),
    ] {
        assert!(!text.contains(leak), "leaked {leak}");
    }
    let audit_path = fx.archive.join(format!("{TAG}.audit"));
    assert_eq!(
        fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        fs::read_to_string(&audit_path)
            .unwrap()
            .contains(&sha256_hex(&data))
    );

    // Recreate missing output from idempotent retry, then verify offline without archive/key.
    fs::remove_file(&fx.public).unwrap();
    fx.export("Epiphytic/tixology").unwrap();
    fx.export("Epiphytic/tixology").unwrap();
    assert_eq!(fs::read(&fx.public).unwrap(), data);
    fs::rename(&fx.archive, fx.root.join("offline")).unwrap();
    fs::remove_file(&fx.key).unwrap();
    fx.verify(TAG, "Epiphytic/tixology").unwrap();
}

#[test]
fn statement_rejects_bad_approvals_leaks_sidecars_and_rebinding() {
    let fx = StatementFixture::new();
    for (k, v) in [
        ("role", json!("CANARY")),
        ("metadata", json!({ "cert": "CANARY" })),
        ("original_sha256", json!("a".repeat(64))),
        ("release_key_sha256", json!("0".repeat(64))),
    ] {
        fx.approve(&[(k, v)]);
        assert_eq!(
            fx.export("Epiphytic/tixology").unwrap_err(),
            "Release statement withheld."
        );
    }
    fx.approve(&[]);
    put_private(&fx.key, fx.issuer_sk.as_bytes());
    assert!(fx.export("Epiphytic/tixology").is_err());
    put_private(&fx.key, fx.release_sk.as_bytes());

    fs::set_permissions(&fx.archive, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(fx.export("Epiphytic/tixology").is_err());
    assert!(!fx.out.exists());
    fs::set_permissions(&fx.archive, fs::Permissions::from_mode(0o700)).unwrap();

    // Valid export, then test signed extra fields, duplicate JSON keys, and sidecars.
    fx.export("Epiphytic/tixology").unwrap();
    let original = fs::read(&fx.public).unwrap();
    for field in ["certificate", "metadata", "links", "transparency", "claims"] {
        let mut signed = fx.statement.clone();
        signed[field] = json!([{ "data": "Q0FOQVJZ" }]);
        let sig = fx.release_sk.sign(&encode(&signed));
        put_private(
            &fx.public,
            &encode(&json!({ "statement": signed, "signature": hex::encode(sig.to_bytes()) })),
        );
        assert!(fx.verify(TAG, "Epiphytic/tixology").is_err());
        assert!(fx.export("Epiphytic/tixology").is_err());
    }
    let dup =
        String::from_utf8(original.clone())
            .unwrap()
            .replacen('{', "{\"signature\":\"CANARY\",", 1);
    put_private(&fx.public, dup.as_bytes());
    assert!(fx.verify(TAG, "Epiphytic/tixology").is_err());
    put_private(&fx.public, &original);
    put_private(&fx.out.join("extra"), PRIVATE);
    assert!(fx.verify(TAG, "Epiphytic/tixology").is_err());
    assert!(fx.export("Epiphytic/tixology").is_err());
    fs::remove_file(fx.out.join("extra")).unwrap();

    // Rebinding after artifact change refused by immutable audit mapping.
    let mut fx2 = StatementFixture::new();
    fx2.export("Epiphytic/tixology").unwrap();
    assert!(fx2.verify("v12.3.5", "Epiphytic/tixology").is_err());
    put_private(&fx2.assets.join("extra"), PRIVATE);
    assert!(fx2.export("Epiphytic/tixology").is_err());
    fs::remove_file(fx2.assets.join("extra")).unwrap();
    put_private(&fx2.assets.join(BUILD_ASSETS[0]), b"changed");
    assert!(fx2.verify(TAG, "Epiphytic/tixology").is_err());
    fx2.statement["sha256"][BUILD_ASSETS[0]] = json!(sha256_hex(b"changed"));
    fx2.approve(&[]);
    fs::rename(&fx2.out, fx2.root.join("prior")).unwrap();
    assert!(fx2.export("Epiphytic/tixology").is_err());
    assert!(!fx2.out.exists());
}

#[test]
fn statement_rejects_symlinks_hardlinks_unsafe_keys_and_pin_substitution() {
    let fx = StatementFixture::new();
    let orig = fx.archive.join("original");
    let copy = fx.root.join("copy");
    fs::rename(&orig, &copy).unwrap();
    symlink(&copy, &orig).unwrap();
    assert!(fx.export("Epiphytic/tixology").is_err());
    fs::remove_file(&orig).unwrap();
    fs::hard_link(&copy, &orig).unwrap();
    assert!(fx.export("Epiphytic/tixology").is_err());
    fs::remove_file(&orig).unwrap();
    fs::rename(&copy, &orig).unwrap();

    fs::set_permissions(&fx.key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fx.export("Epiphytic/tixology").is_err());
    fs::set_permissions(&fx.key, fs::Permissions::from_mode(0o600)).unwrap();

    // Consumer rejects substituted pin and wrong signer.
    fx.export("Epiphytic/tixology").unwrap();
    put_private(&fx.pin, &fx.issuer_sk.verifying_key().to_bytes());
    assert!(fx.verify(TAG, "Epiphytic/tixology").is_err());
    put_private(&fx.pin, &fx.release_pk);
    let mut env: Value = serde_json::from_slice(&fs::read(&fx.public).unwrap()).unwrap();
    env["signature"] = json!(hex::encode(
        fx.issuer_sk.sign(&encode(&fx.statement)).to_bytes()
    ));
    put_private(&fx.public, &encode(&env));
    assert!(fx.verify(TAG, "Epiphytic/tixology").is_err());

    // Untrusted world-writable pin/issuer refused.
    fs::set_permissions(&fx.issuer_pub, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(fx.export("Epiphytic/tixology").is_err());
}

#[test]
fn statement_openssl_consumer_interop_and_exact_size() {
    let fx = StatementFixture::new();
    fx.export("Epiphytic/tixology").unwrap();
    let data = fs::read(&fx.public).unwrap();
    assert_eq!(data.len(), 776);

    // If openssl is available, verify our raw Ed25519 signature via openssl pkeyutl.
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(&fx.release_pk);
    let der_path = fx.root.join("pub.der");
    fs::write(&der_path, &spki).unwrap();
    let env: Value = serde_json::from_slice(&data).unwrap();
    let msg_path = fx.root.join("message");
    let sig_path = fx.root.join("signature");
    fs::write(&msg_path, encode(&env["statement"])).unwrap();
    fs::write(
        &sig_path,
        hex::decode(env["signature"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    if let Ok(out) = Command::new("openssl")
        .args([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            der_path.to_str().unwrap(),
            "-rawin",
            "-in",
            msg_path.to_str().unwrap(),
            "-sigfile",
            sig_path.to_str().unwrap(),
        ])
        .output()
    {
        assert!(
            out.status.success(),
            "openssl verification failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn native_plugin_bundle_is_deterministic_and_readable_by_python_zipfile() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("integrations/agent-turn/hooks")).unwrap();
    fs::create_dir_all(repo.join(".github/scripts")).unwrap();
    fs::write(
        repo.join("integrations/agent-turn/plugin.json"),
        r#"{"name":"agent-turn","version":"0.28.0"}"#,
    )
    .unwrap();
    fs::write(
        repo.join("integrations/agent-turn/hooks/hooks.json"),
        r#"{"hooks":{}}"#,
    )
    .unwrap();
    fs::write(
        repo.join(".github/scripts/stage_codex_release.py"),
        "# stager fixture\n",
    )
    .unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "fx@example.invalid"]);
    git(&["config", "user.name", "Fixture"]);
    git(&["config", "commit.gpgsign", "false"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "release tree"]);
    let commit = git(&["rev-parse", "HEAD"]);

    let zip1 = root.join("b1.zip");
    let zip2 = root.join("b2.zip");
    let r1 = build_plugin_bundle("v1.2.3", &commit, &repo, &zip1).unwrap();
    let r2 = build_plugin_bundle("v1.2.3", &commit, &repo, &zip2).unwrap();
    assert_eq!(r1["sha256"], r2["sha256"]);
    assert_eq!(fs::read(&zip1).unwrap(), fs::read(&zip2).unwrap());

    // Refuses overwrite.
    assert!(build_plugin_bundle("v1.2.3", &commit, &repo, &zip1).is_err());

    // Refuses mismatched commit.
    assert!(build_plugin_bundle("v1.2.3", &"0".repeat(40), &repo, &root.join("bad.zip")).is_err());

    // Public wrapper `bundle_plugin` succeeds cleanly.
    let out3 = root.join("out3");
    let r3 = bundle_plugin("v1.2.3", &commit, &repo, &out3).unwrap();
    assert_eq!(r3["name"], "tix-agent-turn.zip");
    assert_eq!(r3["sha256"], r1["sha256"]);

    // Verify Python zipfile reads manifest.json, stage.py, and plugin/* identically.
    let py_check = Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            r##"
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    names = zf.namelist()
    assert names == ["manifest.json", "stage.py", "plugin/hooks/hooks.json", "plugin/plugin.json"], names
    m = json.loads(zf.read("manifest.json"))
    assert m["format"] == 1 and m["tag"] == "v1.2.3" and m["commit"] == sys.argv[2]
    assert m["plugin_version"] == "0.28.0"
    assert m["codex_versions"] == json.loads(sys.argv[3])
    assert zf.read("stage.py") == b"# stager fixture\n"
"##,
            zip1.to_str().unwrap(),
            &commit,
            &serde_json::to_string(&CODEX_VERSIONS).unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        py_check.status.success(),
        "python zipfile verification failed: {}",
        String::from_utf8_lossy(&py_check.stderr)
    );
}
