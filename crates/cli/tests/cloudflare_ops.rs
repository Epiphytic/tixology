//! End-to-end tests for `tix cloudflare` (credentials, discovery, write-budget)
//! porting `test_credentials.py`, `test_discover.py`, and `test_write_budget.py`.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_plugin_cloud_cloudflare::{
    credentials::{
        BucketMetadata, CloudflareTokenApi, CredentialPurpose, IssuedToken, build_token_policies,
        derive_r2_credentials, ensure_private_r2_bucket, issue_token_with_rollback,
        parse_env_settings, save_env_bytes, scrub_env,
    },
    write_budget::{
        WriteBudgetUsage, build_graphql_query, evaluate_write_budget, parse_graphql_response,
        parse_suppression_state_compat, python_state_key, select_new_alerts,
    },
};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

fn tix(args: &[&str], envs: &[(&str, &str)], remove_envs: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tix"));
    cmd.args(args);
    for key in remove_envs {
        cmd.env_remove(key);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("tix must execute")
}

fn init_git_repo_ignoring_env(root: &Path) {
    let status = Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .expect("git init");
    assert!(status.success());
    fs::write(root.join(".gitignore"), ".env\n.env.lock\n").unwrap();
}

fn install_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn path_with_prefix(dir: &Path) -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    format!("{}:{base}", dir.display())
}

// ---------------------------------------------------------------------------
// Ported from deploy/cloudflare/tests/test_credentials.py (11 tests)
// ---------------------------------------------------------------------------

fn sample_groups() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("Workers Scripts Write".to_owned(), "1".repeat(32)),
        ("Workers Routes Write".to_owned(), "2".repeat(32)),
        (
            "Workers R2 Storage Bucket Item Write".to_owned(),
            "3".repeat(32),
        ),
    ])
}

#[derive(Default)]
struct FakeTokenApi {
    create_result: Option<IssuedToken>,
    delete_results: Vec<Result<Option<String>, PluginError>>,
    token_exists: bool,
    bucket_get: Option<BucketMetadata>,
    bucket_create: Option<BucketMetadata>,
    calls: Vec<String>,
}

impl CloudflareTokenApi for FakeTokenApi {
    fn create_token(
        &mut self,
        _account: &str,
        _name: &str,
        _policies: &[Value],
    ) -> Result<IssuedToken, PluginError> {
        self.calls.push("create_token".to_owned());
        Ok(self.create_result.clone().expect("create_result"))
    }
    fn delete_token(
        &mut self,
        _account: &str,
        token_id: &str,
    ) -> Result<Option<String>, PluginError> {
        self.calls.push(format!("delete_token:{token_id}"));
        if self.delete_results.is_empty() {
            Ok(Some(token_id.to_owned()))
        } else {
            self.delete_results.remove(0)
        }
    }
    fn get_token_exists(&mut self, _account: &str, token_id: &str) -> Result<bool, PluginError> {
        self.calls.push(format!("get_token_exists:{token_id}"));
        Ok(self.token_exists)
    }
    fn get_bucket(
        &mut self,
        _account: &str,
        _name: &str,
    ) -> Result<Option<BucketMetadata>, PluginError> {
        self.calls.push("get_bucket".to_owned());
        Ok(self.bucket_get.clone())
    }
    fn create_bucket(
        &mut self,
        _account: &str,
        _name: &str,
    ) -> Result<BucketMetadata, PluginError> {
        self.calls.push("create_bucket".to_owned());
        Ok(self.bucket_create.clone().expect("bucket_create"))
    }
}

#[test]
fn credentials_terraform_limited_to_account_and_configured_zones() {
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let policies = build_token_policies(
        CredentialPurpose::Terraform,
        &account,
        &sample_groups(),
        std::slice::from_ref(&zone),
        None,
    )
    .unwrap();
    let resources: Vec<&Value> = policies.iter().map(|p| &p["resources"]).collect();
    assert_eq!(
        resources,
        vec![
            &json!({ format!("com.cloudflare.api.account.{account}"): "*" }),
            &json!({ format!("com.cloudflare.api.account.zone.{zone}"): "*" }),
        ]
    );
}

#[test]
fn credentials_state_only_allows_one_bucket_and_s3_secret_is_derived() {
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let policies = build_token_policies(
        CredentialPurpose::R2,
        &account,
        &sample_groups(),
        &[],
        Some("test-state"),
    )
    .unwrap();
    assert_eq!(policies.len(), 1);
    assert_eq!(
        policies[0]["resources"],
        json!({ format!("com.cloudflare.edge.r2.bucket.{account}_default_test-state"): "*" })
    );
    let derived = derive_r2_credentials(&IssuedToken {
        id: zone.clone(),
        value: "sample-key".to_owned(),
    })
    .unwrap();
    assert_eq!(derived.access_key_id, zone);
    assert_eq!(
        derived.secret_access_key,
        hex::encode(Sha256::digest(b"sample-key"))
    );
}

#[test]
fn credentials_private_atomic_env_preserves_comments_and_quotes() {
    let raw = b"# hello\r\nUNRELATED=\"a=b\"\r\nCLOUDFLARE_API_TOKEN=\r\n";
    let updated = save_env_bytes(
        raw,
        &[("CLOUDFLARE_API_TOKEN".to_owned(), "abc".to_owned())],
    );
    assert_eq!(
        updated,
        b"# hello\r\nUNRELATED=\"a=b\"\r\nCLOUDFLARE_API_TOKEN=abc\n"
    );
    let appended = save_env_bytes(
        b"FOO=bar",
        &[("CLOUDFLARE_API_TOKEN".to_owned(), "xyz".to_owned())],
    );
    assert_eq!(appended, b"FOO=bar\nCLOUDFLARE_API_TOKEN=xyz\n");
}

#[test]
fn credentials_delivery_failure_revokes_child() {
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let mut api = FakeTokenApi {
        create_result: Some(IssuedToken {
            id: zone.clone(),
            value: "secret".to_owned(),
        }),
        ..Default::default()
    };
    let err = issue_token_with_rollback(&mut api, &account, "name", &[], |_| {
        Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "delivery_failed",
            "delivery failed",
        ))
    })
    .unwrap_err();
    assert!(err.message.contains("delivery failed"));
    assert_eq!(
        api.calls,
        vec!["create_token", &format!("delete_token:{zone}")]
    );
}

#[test]
fn credentials_refuses_public_bucket() {
    let account = "a".repeat(32);
    let mut api = FakeTokenApi {
        bucket_get: Some(BucketMetadata {
            name: "test-state".to_owned(),
            jurisdiction: Some("default".to_owned()),
            managed_domain_enabled: true,
            custom_domains: vec![],
        }),
        ..Default::default()
    };
    let err = ensure_private_r2_bucket(&mut api, &account, "test-state").unwrap_err();
    assert!(err.message.contains("public"));
}

#[test]
fn credentials_scrub_env_removes_aliases() {
    let mut env = BTreeMap::from([("PATH".to_owned(), "/usr/bin".to_owned())]);
    for alias in [
        "CF_API_KEY",
        "CF_EMAIL",
        "CF_API_TOKEN",
        "CF_ACCOUNT_ID",
        "CLOUDFLARE_EMAIL",
        "CLOUDFLARE_API_KEY",
    ] {
        env.insert(alias.to_owned(), "unexpected".to_owned());
    }
    let scrubbed = scrub_env(&env);
    assert_eq!(scrubbed.len(), 1);
    assert_eq!(scrubbed.get("PATH").map(String::as_str), Some("/usr/bin"));
}

#[test]
fn credentials_cli_terraform_verifies_identity_and_writes_0600_env() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&bin).unwrap();
    init_git_repo_ignoring_env(&root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let log = tmp.path().join("cf.log");
    fs::write(
        root.join(".env"),
        format!(
            "# keep comment\r\nUNRELATED=\"a=b\"\r\nCLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"
        ),
    )
    .unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> "{log}"
case "$*" in
  *"permission-groups list --name Workers Scripts Write"*)
    echo '[{{"id":"{g1}","name":"Workers Scripts Write","is_selectable":true}}]' ;;
  *"permission-groups list --name Workers Routes Write"*)
    echo '[{{"id":"{g2}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"accounts tokens create"*)
    echo '{{"id":"{tok_id}","value":"narrow-child-token"}}' ;;
  *"accounts tokens verify"*)
    test "${{CLOUDFLARE_API_TOKEN:-}}" = "narrow-child-token"
    test -z "${{CF_API_KEY:-}}" && test -z "${{CLOUDFLARE_EMAIL:-}}"
    echo '{{"id":"{tok_id}","status":"active"}}' ;;
  *) exit 1 ;;
esac
"#,
            log = log.display(),
            g1 = "1".repeat(32),
            g2 = "2".repeat(32),
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ],
        &[
            ("PATH", &p),
            ("CLOUDFLARE_API_TOKEN", "operator-secret-key"),
            ("CF_API_KEY", "unexpected"),
            ("CLOUDFLARE_EMAIL", "unexpected@example.com"),
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = fs::read_to_string(root.join(".env")).unwrap();
    assert!(raw.contains("# keep comment\r\nUNRELATED=\"a=b\"\r\n"));
    assert!(raw.contains("CLOUDFLARE_API_TOKEN=narrow-child-token\n"));
    assert!(!raw.contains("operator-secret-key"));
    let mode = fs::metadata(root.join(".env"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn credentials_cli_empty_delete_and_identity_mismatch_revoke_safely() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&bin).unwrap();
    init_git_repo_ignoring_env(&root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let wrong_id = "d".repeat(32);
    let log = tmp.path().join("cf.log");
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> "{log}"
case "$*" in
  *"permission-groups list --name Workers Scripts Write"*)
    echo '[{{"id":"{g1}","name":"Workers Scripts Write","is_selectable":true}}]' ;;
  *"permission-groups list --name Workers Routes Write"*)
    echo '[{{"id":"{g2}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"accounts tokens create"*)
    echo '{{"id":"{tok_id}","value":"ephemeral-secret"}}' ;;
  *"accounts tokens verify"*)
    echo '{{"id":"{wrong_id}","status":"active"}}' ;;
  *"accounts tokens delete {tok_id} --force"*)
    exit 0 ;;
  *"accounts tokens get {tok_id}"*)
    echo "404 Not Found · HTTP /accounts/{account}/tokens/{tok_id}" >&2
    exit 1 ;;
  *) exit 1 ;;
esac
"#,
            log = log.display(),
            g1 = "1".repeat(32),
            g2 = "2".repeat(32),
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p), ("CLOUDFLARE_API_TOKEN", "operator-secret")],
        &[],
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("verification"), "stderr: {stderr}");
    assert!(!stderr.contains("ephemeral-secret"));
    assert!(
        !stderr.contains("Could not confirm revocation"),
        "stderr: {stderr}"
    );
    let calls = fs::read_to_string(&log).unwrap();
    assert!(calls.contains(&format!("accounts tokens delete {tok_id} --force")));
    assert!(calls.contains(&format!("accounts tokens get {tok_id}")));
}

#[test]
fn credentials_cli_r2_probe_retries_roundtrips_and_cleans_up() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&bin).unwrap();
    init_git_repo_ignoring_env(&root);
    let account = "a".repeat(32);
    let tok_id = "b".repeat(32);
    let state_file = tmp.path().join("probe.bin");
    let count_file = tmp.path().join("count.txt");
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nR2_STATE_BUCKET=test-state\n"),
    )
    .unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
case "$*" in
  *"permission-groups list --name Workers R2 Storage Bucket Item Write"*)
    echo '[{{"id":"{g3}","name":"Workers R2 Storage Bucket Item Write","is_selectable":true}}]' ;;
  *"r2 buckets get test-state"*)
    echo '{{"name":"test-state","jurisdiction":"default"}}' ;;
  *"r2 buckets domains managed get test-state"*)
    echo '{{"enabled":false}}' ;;
  *"r2 buckets domains custom list --bucket-name test-state"*)
    echo '{{"domains":[]}}' ;;
  *"accounts tokens create"*)
    echo '{{"id":"{tok_id}","value":"sample-r2-token"}}' ;;
  *) exit 1 ;;
esac
"#,
            g3 = "3".repeat(32),
        ),
    );
    install_script(
        &bin,
        "curl",
        &format!(
            r#"
cat >/dev/null
n=0
if [ -f "{count}" ]; then n=$(cat "{count}"); fi
n=$((n + 1))
echo "$n" > "{count}"
if [ "$n" -eq 1 ]; then
  printf "401"
  exit 22
fi
method=""
upload=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--request" ]; then method="$a"; fi
  if [ "$prev" = "--upload-file" ]; then upload="$a"; fi
  prev="$a"
done
case "$method" in
  PUT) cp "$upload" "{sf}"; printf "200" ;;
  GET) cat "{sf}"; printf "200" ;;
  DELETE) rm -f "{sf}"; printf "200" ;;
  *) exit 1 ;;
esac
"#,
            count = count_file.display(),
            sf = state_file.display(),
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "r2",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p), ("CLOUDFLARE_API_TOKEN", "operator-secret")],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected_secret = hex::encode(Sha256::digest(b"sample-r2-token"));
    let env_text = fs::read_to_string(root.join(".env")).unwrap();
    assert!(env_text.contains(&format!("R2_ACCESS_KEY_ID={tok_id}\n")));
    assert!(env_text.contains(&format!("R2_SECRET_ACCESS_KEY={expected_secret}\n")));
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "4");
    assert!(!state_file.exists());
}

#[test]
fn credentials_cli_r2_failed_probe_and_cleanup_preserve_primary_error() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&bin).unwrap();
    init_git_repo_ignoring_env(&root);
    let account = "a".repeat(32);
    let tok_id = "b".repeat(32);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nR2_STATE_BUCKET=test-state\n"),
    )
    .unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
case "$*" in
  *"permission-groups list --name Workers R2 Storage Bucket Item Write"*)
    echo '[{{"id":"{g3}","name":"Workers R2 Storage Bucket Item Write","is_selectable":true}}]' ;;
  *"r2 buckets get test-state"*)
    echo '{{"name":"test-state","jurisdiction":"default"}}' ;;
  *"r2 buckets domains managed get test-state"*)
    echo '{{"enabled":false}}' ;;
  *"r2 buckets domains custom list --bucket-name test-state"*)
    echo '{{"domains":[]}}' ;;
  *"accounts tokens create"*)
    echo '{{"id":"{tok_id}","value":"sample-r2-secret"}}' ;;
  *"accounts tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
            g3 = "3".repeat(32),
        ),
    );
    install_script(
        &bin,
        "curl",
        r#"
cat >/dev/null
method=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--request" ]; then method="$a"; fi
  prev="$a"
done
case "$method" in
  PUT) printf "200" ;;
  GET) printf "500"; exit 22 ;;
  DELETE) printf "503"; exit 22 ;;
esac
"#,
    );
    let expected_secret = hex::encode(Sha256::digest(b"sample-r2-secret"));
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "r2",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p), ("CLOUDFLARE_API_TOKEN", "operator-secret")],
        &[],
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GET") && stderr.contains("500"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("cleanup"), "stderr: {stderr}");
    assert!(!stderr.contains(&expected_secret));
}

// ---------------------------------------------------------------------------
// Ported from deploy/cloudflare/tests/test_discover.py (9 tests)
// ---------------------------------------------------------------------------

struct DiscoverFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    log: PathBuf,
    account: String,
    zone: String,
    sub: String,
    template: Vec<u8>,
}

impl DiscoverFixture {
    fn new(extra_zone_json: &str, fail_cf: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let bin = tmp.path().join("bin");
        let log = tmp.path().join("cf.log");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&bin).unwrap();
        init_git_repo_ignoring_env(&root);
        let template = b"# private setup\nCUSTOM=\"literal=$HOME\"\n".to_vec();
        fs::write(root.join(".env.example"), &template).unwrap();
        let account = "a".repeat(32);
        let other = "b".repeat(32);
        let zone = "c".repeat(32);
        let sub = "d".repeat(32);
        let pend = "e".repeat(32);
        let other_zone = "f".repeat(32);
        let fail_clause = if fail_cf {
            "echo fixture-operator-key >&2; exit 1"
        } else {
            ""
        };
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
echo "$*" >> "{log}"
test "${{CLOUDFLARE_API_TOKEN:-}}" = "fixture-operator-key"
test "$(pwd)" != "{root}"
{fail_clause}
resource="$1"
page=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--page" ]; then page="$a"; fi
  prev="$a"
done
if [ "$resource" = "accounts" ]; then
  case "$page" in
    1) echo '[{{"id":"{other}","name":"Other"}}]' ;;
    2) echo '[{{"id":"{account}","name":"Team"}}]' ;;
    *) echo '[]' ;;
  esac
elif [ "$resource" = "zones" ]; then
  case "$page" in
    1) echo '[{{"name":"example.org","id":"{zone}","status":"active","account":{{"id":"{account}"}}}}]' ;;
    2) echo '[{{"name":"dev.example.org","id":"{sub}","status":"active","account":{{"id":"{account}"}}}},{{"name":"tix.dev.example.org","id":"{pend}","status":"pending","account":{{"id":"{account}"}}}},{{"name":"tix.dev.example.org","id":"{other_zone}","status":"active","account":{{"id":"{other}"}}}}{extra_zone_json}]' ;;
    *) echo '[]' ;;
  esac
else
  exit 1
fi
"#,
                log = log.display(),
                root = root.display(),
            ),
        );
        Self {
            _tmp: tmp,
            root,
            bin,
            log,
            account,
            zone,
            sub,
            template,
        }
    }

    fn run(&self, extra_args: &[&str]) -> Output {
        let p = path_with_prefix(&self.bin);
        let mut args = vec![
            "cloudflare",
            "credentials",
            "discover",
            "--root",
            self.root.to_str().unwrap(),
        ];
        args.extend_from_slice(extra_args);
        tix(
            &args,
            &[
                ("PATH", &p),
                ("CLOUDFLARE_API_TOKEN", "fixture-operator-key"),
            ],
            &[],
        )
    }
}

#[test]
fn discover_fresh_config_selects_longest_active_zone_from_all_pages() {
    let fx = DiscoverFixture::new("", false);
    let out = fx.run(&[
        "--account-id",
        &fx.account,
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "tix.example.org",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = fs::read(fx.root.join(".env")).unwrap();
    assert!(
        raw.windows(fx.template.len())
            .any(|w| w == fx.template.as_slice())
    );
    assert!(!raw.windows(20).any(|w| w == b"fixture-operator-key"));
    let cfg = parse_env_settings(std::str::from_utf8(&raw).unwrap()).unwrap();
    assert_eq!(
        cfg.get("DEV_ZONE_ID").map(String::as_str),
        Some(fx.sub.as_str())
    );
    assert_eq!(
        cfg.get("PROD_ZONE_ID").map(String::as_str),
        Some(fx.zone.as_str())
    );
    assert_eq!(
        cfg.get("CLOUDFLARE_ACCOUNT_ID").map(String::as_str),
        Some(fx.account.as_str())
    );
    assert_eq!(
        cfg.get("DEV_HOSTNAME").map(String::as_str),
        Some("tix.dev.example.org")
    );
    assert_eq!(
        cfg.get("R2_STATE_BUCKET").map(String::as_str),
        Some("tixology-terraform-state")
    );
    let mode = fs::metadata(fx.root.join(".env"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let log = fs::read_to_string(&fx.log).unwrap();
    assert_eq!(log.lines().count(), 6);

    // Rerun must be byte-identical.
    let rerun = fx.run(&[]);
    assert_eq!(rerun.status.code(), Some(0));
    assert_eq!(fs::read(fx.root.join(".env")).unwrap(), raw);
}

#[test]
fn discover_duplicate_matching_zones_fail_without_writing() {
    let dup = format!(
        ",{{\"name\":\"dev.example.org\",\"id\":\"{}\",\"status\":\"active\",\"account\":{{\"id\":\"{}\"}}}}",
        "9".repeat(32),
        "a".repeat(32),
    );
    let fx = DiscoverFixture::new(&dup, false);
    let out = fx.run(&[
        "--account-id",
        &fx.account,
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "tix.example.org",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(!fx.root.join(".env").exists());
}

#[test]
fn discover_rejects_stale_zone_mismatched_host_invisible_account_and_missing_selection() {
    let fx = DiscoverFixture::new("", false);
    // Missing --account-id non-interactively
    let out = fx.run(&[
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "tix.example.org",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--account-id"));
    assert!(!fx.root.join(".env").exists());

    // Mismatched hostname suffix
    let out = fx.run(&[
        "--account-id",
        &fx.account,
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "notexample.org",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("zone"));
    assert!(!fx.root.join(".env").exists());

    // Stale zone preserved
    let mut initial = fx.template.clone();
    initial.extend_from_slice(format!("DEV_ZONE_ID={}\n", fx.zone).as_bytes());
    fs::write(fx.root.join(".env"), &initial).unwrap();
    let out = fx.run(&[
        "--account-id",
        &fx.account,
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "tix.example.org",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("DEV_ZONE_ID"));
    assert_eq!(fs::read(fx.root.join(".env")).unwrap(), initial);

    // Invisible existing account
    fs::write(
        fx.root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={}\n", "e".repeat(32)),
    )
    .unwrap();
    let out = fx.run(&[
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "tix.example.org",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("account"));
}

#[test]
fn discover_cli_failure_is_actionable_without_exposing_secrets() {
    let fx = DiscoverFixture::new("", true);
    let out = fx.run(&[
        "--account-id",
        &fx.account,
        "--dev-hostname",
        "tix.dev.example.org",
        "--prod-hostname",
        "tix.example.org",
    ]);
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cf auth"), "stderr: {stderr}");
    assert!(!stderr.contains("fixture-operator-key"));
    assert!(!fx.root.join(".env").exists());
}

// ---------------------------------------------------------------------------
// Ported from deploy/cloudflare/tests/test_write_budget.py (7 tests + CLI e2e)
// ---------------------------------------------------------------------------

fn sample_usage(now: i64) -> WriteBudgetUsage {
    WriteBudgetUsage {
        start: now - 86_400,
        end: now + 86_400,
        asof: now,
        environment: "dev".to_owned(),
        namespace: "a".repeat(32),
        name: "demo".to_owned(),
        account: 8_000_001,
        today: 7_000_000,
        project: 1_000_000,
        project_today: 900_000,
        rate: 50_001,
        last_bucket_unix: Some(now),
        near_publication: 0,
    }
}

#[test]
fn write_budget_projection_overage_and_sticky_suppression() {
    let now = 1_800_000_000i64;
    let r = evaluate_write_budget(sample_usage(now), now, 10_000_000, &[80, 100], 50_000).unwrap();
    assert_eq!(r.estimated_overage_usd, Some(0));
    assert_eq!(r.projected_overage_usd, Some(7));
    assert!(r.alerts.contains(&"threshold-80".to_owned()));
    assert!(r.alerts.contains(&"rate".to_owned()));

    let mut over = sample_usage(now);
    over.account = 10_000_001;
    let over_r = evaluate_write_budget(over, now, 10_000_000, &[80, 100], 50_000).unwrap();
    assert_eq!(over_r.estimated_overage_usd, Some(1));

    let (first, state) = select_new_alerts(&r, None);
    assert!(!first.is_empty());
    assert!(select_new_alerts(&r, Some(&state)).0.is_empty());

    let mut new_cycle = r.clone();
    new_cycle.usage.start = 1;
    assert!(!select_new_alerts(&new_cycle, Some(&state)).0.is_empty());

    let mut cleared = r.clone();
    cleared.alerts.clear();
    let (_, cleared_state) = select_new_alerts(&cleared, Some(&state));
    assert_eq!(
        select_new_alerts(&r, Some(&cleared_state)).0,
        vec!["projected".to_owned(), "rate".to_owned()]
    );

    assert!(parse_suppression_state_compat(br#"["malformed"]"#).is_err());
    let q = build_graphql_query(
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-01T23:00:00Z",
        &"a".repeat(32),
        "demo",
    )
    .unwrap();
    assert!(q.contains("namespaceId"));
    assert!(q.contains("datetimeFiveMinutes"));
    assert!(!q.contains("mutation"));
    assert_eq!(q.matches("durableObjectsPeriodicGroups").count(), 3);
}

#[test]
fn write_budget_graphql_errors_truncation_and_publication_overlap() {
    let parse_ts = |s: &str| -> Result<i64, PluginError> {
        if s == "2026-01-01T00:05:00Z" {
            Ok(1_767_225_900)
        } else {
            Ok(1_767_222_000)
        }
    };
    let ok_payload = json!({
        "data": {
            "viewer": {
                "accounts": [{
                    "allDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 44 } }],
                    "projectDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 35 } }],
                    "recent": [
                        { "dimensions": { "datetimeFiveMinutes": "2026-01-01T00:05:00Z" }, "sum": { "rowsWritten": 15 } },
                        { "dimensions": { "datetimeFiveMinutes": "2026-01-01T00:00:00Z" }, "sum": { "rowsWritten": 20 } }
                    ]
                }]
            }
        }
    });
    let parsed = parse_graphql_response(
        &serde_json::to_vec(&ok_payload).unwrap(),
        1_767_220_000,
        1_767_300_000,
        1_767_226_200,
        "dev",
        &"a".repeat(32),
        "demo",
        "2026-01-01",
        &[1_767_225_800, 1_767_225_799],
        parse_ts,
    )
    .unwrap();
    assert_eq!(parsed.usage.account, 44);
    assert_eq!(parsed.usage.rate, 35);
    assert_eq!(parsed.usage.near_publication, 15);

    assert!(
        parse_graphql_response(
            br#"{"errors":[{"message":"denied"}]}"#,
            0,
            100,
            50,
            "dev",
            &"a".repeat(32),
            "demo",
            "2026-01-01",
            &[],
            parse_ts,
        )
        .is_err()
    );
    let truncated = json!({
        "data": {
            "viewer": {
                "accounts": [{
                    "allDays": [],
                    "projectDays": [],
                    "recent": (0..100).map(|i| json!({
                        "dimensions": { "datetimeFiveMinutes": format!("2026-01-01T00:{i:02}:00Z") },
                        "sum": { "rowsWritten": 1 }
                    })).collect::<Vec<_>>()
                }]
            }
        }
    });
    assert!(
        parse_graphql_response(
            &serde_json::to_vec(&truncated).unwrap(),
            0,
            100,
            50,
            "dev",
            &"a".repeat(32),
            "demo",
            "2026-01-01",
            &[],
            parse_ts,
        )
        .is_err()
    );
}

fn spawn_mock_graphql(responses: Vec<String>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for body in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}/graphql"), handle)
}

#[test]
fn write_budget_cli_e2e_suppression_and_corrupt_state_rearm() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 2026-01-02T00:05:00Z -> asof = 2026-01-02T00:00:00Z
    let now = 1_767_312_300i64;
    let ns = "a".repeat(32);
    let payload = json!({
        "data": {
            "viewer": {
                "accounts": [{
                    "allDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 8_000_001 } }],
                    "projectDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 1_000_000 } }],
                    "recent": [{ "dimensions": { "datetimeFiveMinutes": "2026-01-01T23:55:00Z" }, "sum": { "rowsWritten": 60_000 } }]
                }]
            }
        }
    })
    .to_string();

    let (url, handle) = spawn_mock_graphql(vec![payload.clone(), payload.clone(), payload]);
    let run_once = || {
        tix(
            &[
                "cloudflare",
                "write-budget",
                "--environment",
                "dev",
                "--namespace",
                &ns,
                "--project",
                "demo",
                "--start",
                "2026-01-01",
                "--end",
                "2026-01-03",
                "--state",
                state_dir.to_str().unwrap(),
                "--allowance",
                "10000000",
                "--threshold",
                "80",
                "--threshold",
                "100",
                "--hourly",
                "50000",
                "--graphql-url",
                &url,
                "--now",
                &now.to_string(),
            ],
            &[
                ("CLOUDFLARE_ACCOUNT_ID", "acct-demo"),
                ("CLOUDFLARE_API_TOKEN", "secret-analytics-tok"),
            ],
            &[],
        )
    };

    let first = run_once();
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let j1: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(j1["estimated_overage_usd"], 0);
    assert_eq!(j1["projected_overage_usd"], 7);
    assert!(j1["billing"].as_str().unwrap().contains("unavailable"));
    assert!(
        j1["new_alerts"]
            .as_array()
            .unwrap()
            .contains(&json!("threshold-80"))
    );
    assert!(
        j1["new_alerts"]
            .as_array()
            .unwrap()
            .contains(&json!("rate"))
    );

    let state_key = python_state_key("acct-demo", "dev", &ns, "demo");
    assert!(state_dir.join(&state_key).is_file());

    let second = run_once();
    assert_eq!(second.status.code(), Some(0));
    let j2: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(j2["new_alerts"], json!([]));

    // Corrupt state file rearms alerts and emits state_warning.
    fs::write(state_dir.join(&state_key), b"not-json").unwrap();
    let third = run_once();
    assert_eq!(third.status.code(), Some(0));
    let j3: Value = serde_json::from_slice(&third.stdout).unwrap();
    assert!(j3["state_warning"].as_str().unwrap().contains("rearmed"));
    assert!(!j3["new_alerts"].as_array().unwrap().is_empty());

    handle.join().unwrap();
}

// ---------------------------------------------------------------------------
// pcr-04 v2 regression tests (B1, B2, B3, S1, S2, S8, N2, N4, N5)
// ---------------------------------------------------------------------------

#[test]
fn b1_credentials_missing_value_revokes_orphaned_token() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    let log = root.join("cf.log");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *"tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
            log = log.display()
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p)],
        &["CLOUDFLARE_API_TOKEN"],
    );
    assert_eq!(out.status.code(), Some(1));
    let calls = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        calls.contains(&format!("tokens delete {tok_id} --force")),
        "expected orphaned token to be revoked; calls:\n{calls}"
    );
}

#[test]
fn b2_credentials_r2_fails_closed_on_missing_domains_or_bad_jurisdiction() {
    let account = "a".repeat(32);
    let bucket = "state-bucket";
    let perm_id = "d".repeat(32);
    let tok_id = "e".repeat(32);

    // Case 1: get_bucket returns custom domains object without `domains` array.
    // Case 2: get_bucket returns non-string jurisdiction (e.g. 123).
    // Case 3: create_bucket returns custom domains object without `domains` array.
    // Case 4: create_bucket returns non-string jurisdiction (e.g. true).
    let cases = [
        ("get_missing_domains", false, r#""default""#, r#"{}"#),
        (
            "get_bad_domains_type",
            false,
            r#""default""#,
            r#"{"domains":"none"}"#,
        ),
        ("get_bad_jurisdiction", false, "123", r#"{"domains":[]}"#),
        ("create_missing_domains", true, r#""default""#, r#"{}"#),
        ("create_bad_jurisdiction", true, "true", r#"{"domains":[]}"#),
    ];

    for (label, use_create, juris, custom_json) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(
            root.join(".env"),
            format!("CLOUDFLARE_ACCOUNT_ID={account}\nR2_STATE_BUCKET={bucket}\n"),
        )
        .unwrap();
        let log = root.join("cf.log");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let get_body = if use_create {
            r#"echo '[10006] 404 Not Found' >&2; exit 1"#
        } else {
            &format!(r#"echo '{{"name":"{bucket}","jurisdiction":{juris}}}'"#)
        };
        let create_body = format!(r#"echo '{{"name":"{bucket}","jurisdiction":{juris}}}'"#);
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers R2 Storage Bucket Item Write","is_selectable":true}}]' ;;
  *"r2 buckets get"*)
    {get_body} ;;
  *"r2 buckets create"*)
    {create_body} ;;
  *"domains managed get"*)
    echo '{{"enabled":false}}' ;;
  *"domains custom list"*)
    echo '{custom_json}' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"should-not-happen"}}' ;;
  *) exit 1 ;;
esac
"#,
                log = log.display()
            ),
        );
        let p = path_with_prefix(&bin);
        let out = tix(
            &[
                "cloudflare",
                "credentials",
                "r2",
                "--root",
                root.to_str().unwrap(),
            ],
            &[("PATH", &p)],
            &["CLOUDFLARE_API_TOKEN"],
        );
        assert_eq!(out.status.code(), Some(1), "case={label}");
        let calls = fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !calls.contains("tokens create"),
            "case={label} must not mint token; calls:\n{calls}"
        );
    }
}

#[test]
fn b3_credentials_sigint_during_verify_revokes_token() {
    use std::os::unix::process::CommandExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    let log = root.join("cf.log");
    let marker = root.join("verifying");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"live-secret-tok-123456"}}' ;;
  *"tokens verify"*)
    touch '{marker}'
    sleep 15
    echo '{{"id":"{tok_id}","status":"active"}}' ;;
  *"tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
            log = log.display(),
            marker = marker.display()
        ),
    );
    let p = path_with_prefix(&bin);
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ])
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env("PATH", &p)
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(marker.exists(), "cf tokens verify never started");
    let start = std::time::Instant::now();
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "SIGINT handling hung for {:?}",
        start.elapsed()
    );
    assert_ne!(out.status.code(), Some(0));
    let calls = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        calls.contains(&format!("tokens delete {tok_id} --force")),
        "expected SIGINT to revoke live token; calls:\n{calls}"
    );
    let env_text = fs::read_to_string(root.join(".env")).unwrap();
    assert!(!env_text.contains("live-secret-tok-123456"));
}

#[test]
fn s1_discovery_duplicate_ids_stops_on_second_page() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    fs::write(root.join(".env.example"), b"").unwrap();
    let account = "a".repeat(32);
    let count_file = root.join("calls");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo 1 >> '{count}'
if [ "$(wc -l < '{count}')" -ge 20 ]; then
  echo '[]'
else
  echo '[{{"id":"{account}","name":"Team"}}]'
fi
"#,
            count = count_file.display()
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "discover",
            "--account-id",
            &account,
            "--dev-hostname",
            "dev.example.org",
            "--prod-hostname",
            "prod.example.org",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p)],
        &["CLOUDFLARE_API_TOKEN"],
    );
    assert_eq!(out.status.code(), Some(1));
    let calls = fs::read_to_string(&count_file)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(calls, 2, "expected paging to stop on page 2, got {calls}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("duplicate IDs"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn s2_write_budget_refuses_non_loopback_graphql_url() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let ns = "a".repeat(32);
    let now = 1_767_312_300i64;
    for bad_url in [
        "http://192.0.2.1:8080/graphql",
        "http://example.com/graphql",
        "https://evil.example/graphql",
        "http://127.0.0.1.evil.example/graphql",
        "http://user:pass@127.0.0.1:8080/graphql",
    ] {
        let out = tix(
            &[
                "cloudflare",
                "write-budget",
                "--environment",
                "dev",
                "--namespace",
                &ns,
                "--project",
                "demo",
                "--start",
                "2026-01-01",
                "--end",
                "2026-01-03",
                "--state",
                state_dir.to_str().unwrap(),
                "--graphql-url",
                bad_url,
                "--now",
                &now.to_string(),
            ],
            &[
                ("CLOUDFLARE_ACCOUNT_ID", "acct-demo"),
                ("CLOUDFLARE_API_TOKEN", "secret-analytics-tok"),
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(2), "url={bad_url}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("ValueError"),
            "expected ValueError for {bad_url}, got: {stderr}"
        );
        assert!(!stderr.contains("secret-analytics-tok"));
    }
}

#[test]
fn n2_discovery_empty_hostname_flag_keeps_existing_env() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let initial = format!(
        "CLOUDFLARE_ACCOUNT_ID={account}\nDEV_HOSTNAME=dev.example.org\nPROD_HOSTNAME=prod.example.org\nDEV_ZONE_ID={zone}\nPROD_ZONE_ID={zone}\nR2_STATE_BUCKET=state-bucket\n"
    );
    fs::write(root.join(".env"), &initial).unwrap();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
case "$*" in
  accounts*"--page 1"*) echo '[{{"id":"{account}","name":"Team"}}]' ;;
  zones*"--page 1"*) echo '[{{"id":"{zone}","name":"example.org","status":"active","account":{{"id":"{account}"}}}}]' ;;
  *) echo '[]' ;;
esac
"#
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "discover",
            "--dev-hostname",
            "",
            "--prod-hostname",
            "",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p)],
        &["CLOUDFLARE_API_TOKEN"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(root.join(".env")).unwrap(), initial);
}

fn n4_mock_graphql_responses(is_root: bool, payload: String) -> Vec<String> {
    if is_root {
        vec![payload]
    } else {
        vec![payload.clone(), payload]
    }
}

#[test]
fn n4_root_euid_uses_single_mock_graphql_response_without_deadlock() {
    let payload = r#"{"data":{"ok":true}}"#.to_owned();
    let root_responses = n4_mock_graphql_responses(true, payload.clone());
    assert_eq!(root_responses.len(), 1);
    assert_eq!(n4_mock_graphql_responses(false, payload).len(), 2);

    let (url, handle) = spawn_mock_graphql(root_responses);
    let addr = url
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/graphql")
        .unwrap();
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .write_all(b"POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    handle.join().unwrap();
}

#[test]
fn n4_write_budget_creates_state_dir_0700_and_exits_2_on_unreadable_state() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("new-parent/state");
    let now = 1_767_312_300i64;
    let ns = "a".repeat(32);
    let payload = json!({
        "data": {
            "viewer": {
                "accounts": [{
                    "allDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 10 } }],
                    "projectDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 10 } }],
                    "recent": [{ "dimensions": { "datetimeFiveMinutes": "2026-01-01T23:55:00Z" }, "sum": { "rowsWritten": 10 } }]
                }]
            }
        }
    })
    .to_string();
    let is_root = unsafe { libc::geteuid() } == 0;
    let (url, handle) = spawn_mock_graphql(n4_mock_graphql_responses(is_root, payload));
    let first = tix(
        &[
            "cloudflare",
            "write-budget",
            "--environment",
            "dev",
            "--namespace",
            &ns,
            "--project",
            "demo",
            "--start",
            "2026-01-01",
            "--end",
            "2026-01-03",
            "--state",
            state_dir.to_str().unwrap(),
            "--graphql-url",
            &url,
            "--now",
            &now.to_string(),
        ],
        &[
            ("CLOUDFLARE_ACCOUNT_ID", "acct-demo"),
            ("CLOUDFLARE_API_TOKEN", "secret-analytics-tok"),
        ],
        &[],
    );
    assert_eq!(first.status.code(), Some(0));
    assert_eq!(
        fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(state_dir.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // Unreadable state file (chmod 000) must exit 2 with OSError (unless root).
    if !is_root {
        let state_key = python_state_key("acct-demo", "dev", &ns, "demo");
        let state_path = state_dir.join(&state_key);
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o000)).unwrap();
        let second = tix(
            &[
                "cloudflare",
                "write-budget",
                "--environment",
                "dev",
                "--namespace",
                &ns,
                "--project",
                "demo",
                "--start",
                "2026-01-01",
                "--end",
                "2026-01-03",
                "--state",
                state_dir.to_str().unwrap(),
                "--graphql-url",
                &url,
                "--now",
                &now.to_string(),
            ],
            &[
                ("CLOUDFLARE_ACCOUNT_ID", "acct-demo"),
                ("CLOUDFLARE_API_TOKEN", "secret-analytics-tok"),
            ],
            &[],
        );
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(second.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&second.stderr).contains("OSError"));
    }
    handle.join().unwrap();
}

#[test]
fn n5_issue_token_with_rollback_preserves_original_error_context() {
    let account = "a".repeat(32);
    let token_id = "c".repeat(32);
    let mut api = FakeTokenApi {
        create_result: Some(IssuedToken {
            id: token_id.clone(),
            value: "tok_valid_12345".to_owned(),
        }),
        delete_results: vec![Ok(None)],
        token_exists: true,
        ..Default::default()
    };
    let err = issue_token_with_rollback(&mut api, &account, "name", &[], |_| {
        Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "deliver_boom",
            "original delivery failure",
        ))
    })
    .unwrap_err();
    assert_eq!(err.code, "token_revocation_unconfirmed");
    assert!(
        err.message.contains(&token_id),
        "missing token ID: {}",
        err.message
    );
    assert!(
        err.message.contains("original delivery failure"),
        "missing original error context: {}",
        err.message
    );
}

#[test]
fn s8_discovery_interactive_account_and_hostname_choices() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    fs::write(root.join(".env.example"), b"").unwrap();
    let other = "1".repeat(32);
    let account = "a".repeat(32);
    let zone = "c".repeat(32);
    let sub = "d".repeat(32);
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
case "$*" in
  accounts*"--page 1"*) echo '[{{"id":"{other}","name":"Other"}},{{"id":"{account}","name":"Team"}}]' ;;
  zones*"--page 1"*) echo '[{{"id":"{zone}","name":"example.org","status":"active","account":{{"id":"{account}"}}}},{{"id":"{sub}","name":"dev.example.org","status":"active","account":{{"id":"{account}"}}}}]' ;;
  *) echo '[]' ;;
esac
"#
        ),
    );
    let p = path_with_prefix(&bin);
    let py = r#"
import os, pty, select, subprocess, sys, time
bin_path, root = sys.argv[1], sys.argv[2]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "cloudflare", "credentials", "discover", "--root", root],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True,
    env={k: v for k, v in os.environ.items() if k != "CLOUDFLARE_API_TOKEN"},
)
os.close(slave)
answers = iter([b"2\n", b"tix.dev.example.org\n", b"tix.example.org\n", b"\n"])
out = bytearray()
deadline = time.monotonic() + 10
sent = 0
while time.monotonic() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        out.extend(chunk)
        low = bytes(out).lower()
        prompts = [b"number: ", b"dev hostname: ", b"prod hostname: ", b"state bucket [tixology-terraform-state]: "]
        if sent < len(prompts) and prompts[sent] in low:
            os.write(master, next(answers))
            sent += 1
    elif proc.poll() is not None:
        # Drain any trailing output before leaving the loop.
        while True:
            r2, _, _ = select.select([master], [], [], 0.05)
            if not r2:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
        break
rc = proc.wait(timeout=5)
os.close(master)
sys.stdout.buffer.write(out)
sys.exit(rc)
"#;
    let out = Command::new("python3")
        .args([
            "-B",
            "-c",
            py,
            env!("CARGO_BIN_EXE_tix"),
            root.to_str().unwrap(),
        ])
        .env("PATH", &p)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "pty output:\n{stdout}");
    assert!(
        stdout.contains("Active zones: dev.example.org, example.org"),
        "pty output:\n{stdout}"
    );
    let env_text = fs::read_to_string(root.join(".env")).unwrap();
    assert!(env_text.contains(&format!("DEV_ZONE_ID={sub}")));
    assert!(env_text.contains(&format!("PROD_ZONE_ID={zone}")));
    assert!(env_text.contains("R2_STATE_BUCKET=tixology-terraform-state"));
}

// ---------------------------------------------------------------------------
// pcr-04 v3 regression tests (F2, F3, F4, F5, F6)
// ---------------------------------------------------------------------------

#[test]
fn f2_cf_grandchild_holding_stdout_preserves_output_and_interrupt_during_create_revokes() {
    use std::os::unix::process::CommandExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    let log = root.join("cf.log");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();

    // Case A: cf tokens create prints JSON, spawns background grandchild holding stdout, and exits 0.
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    printf '{{"id":"{tok_id}","value":"gc-hold-tok-123456"}}\n'
    (sleep 4) &
    exit 0 ;;
  *"tokens verify"*)
    echo '{{"id":"{tok_id}","status":"active"}}' ;;
  *"tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
            log = log.display()
        ),
    );
    let p = path_with_prefix(&bin);
    let out = tix(
        &[
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ],
        &[("PATH", &p)],
        &["CLOUDFLARE_API_TOKEN"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "grandchild holding stdout must not discard token JSON; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::read_to_string(root.join(".env"))
            .unwrap()
            .contains("gc-hold-tok-123456")
    );

    // Case B: SIGINT arrives during tokens create -> create completes so ID is captured, then revoked!
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    fs::write(&log, "").unwrap();
    let create_marker = root.join("creating");
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    touch '{marker}'
    sleep 0.4
    echo '{{"id":"{tok_id}","value":"mid-create-tok-99999"}}' ;;
  *"tokens verify"*)
    echo '{{"id":"{tok_id}","status":"active"}}' ;;
  *"tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
            log = log.display(),
            marker = create_marker.display()
        ),
    );
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ])
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env("PATH", &p)
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if create_marker.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(create_marker.exists(), "cf tokens create never started");
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
    }
    let out_b = child.wait_with_output().unwrap();
    assert_ne!(out_b.status.code(), Some(0));
    let calls_b = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        calls_b.contains(&format!("tokens delete {tok_id} --force")),
        "expected interrupt during create to still revoke token; calls:\n{calls_b}"
    );
    assert!(
        !fs::read_to_string(root.join(".env"))
            .unwrap()
            .contains("mid-create-tok-99999")
    );
}

#[test]
fn f3_discover_prompt_exits_promptly_on_sigint_and_sigterm_without_writing_env() {
    let other = "1".repeat(32);
    let account = "a".repeat(32);
    let zone = "c".repeat(32);
    let py = r#"
import os, pty, select, signal, subprocess, sys, time
bin_path, root, sig = sys.argv[1], sys.argv[2], int(sys.argv[3])
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "cloudflare", "credentials", "discover", "--root", root],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True, start_new_session=True,
    env={k: v for k, v in os.environ.items() if k != "CLOUDFLARE_API_TOKEN"},
)
os.close(slave)
out = bytearray()
deadline = time.monotonic() + 5
signalled = False
t_sig = None
while time.monotonic() < deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        out.extend(chunk)
        if not signalled and b"number:" in bytes(out).lower():
            os.killpg(proc.pid, sig)
            signalled = True
            t_sig = time.monotonic()
    elif signalled and proc.poll() is not None:
        break
assert signalled, f"prompt never appeared: {out!r}"
rc = proc.wait(timeout=3)
elapsed = time.monotonic() - t_sig
os.close(master)
print(f"rc={rc} elapsed={elapsed:.3f}")
sys.exit(0 if elapsed < 2.0 and rc != 0 else 1)
"#;
    for sig in [libc::SIGINT, libc::SIGTERM] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(root.join(".env.example"), b"").unwrap();
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
case "$*" in
  accounts*"--page 1"*) echo '[{{"id":"{other}","name":"Other"}},{{"id":"{account}","name":"Team"}}]' ;;
  zones*"--page 1"*) echo '[{{"id":"{zone}","name":"example.org","status":"active","account":{{"id":"{account}"}}}}]' ;;
  *) echo '[]' ;;
esac
"#
            ),
        );
        let p = path_with_prefix(&bin);
        let out = Command::new("python3")
            .args([
                "-B",
                "-c",
                py,
                env!("CARGO_BIN_EXE_tix"),
                root.to_str().unwrap(),
                &sig.to_string(),
            ])
            .env("PATH", &p)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "sig={sig} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !root.join(".env").exists(),
            "sig={sig} must not write .env after prompt interrupt"
        );
    }
}

#[test]
fn f4_write_budget_creates_relative_state_dirs_0700() {
    let tmp = tempfile::tempdir().unwrap();
    let now = 1_767_312_300i64;
    let ns = "a".repeat(32);
    let payload = json!({
        "data": {
            "viewer": {
                "accounts": [{
                    "allDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 10 } }],
                    "projectDays": [{ "dimensions": { "date": "2026-01-01" }, "sum": { "rowsWritten": 10 } }],
                    "recent": [{ "dimensions": { "datetimeFiveMinutes": "2026-01-01T23:55:00Z" }, "sum": { "rowsWritten": 10 } }]
                }]
            }
        }
    })
    .to_string();
    let (url, handle) = spawn_mock_graphql(vec![payload.clone(), payload]);
    for rel in ["budget-state", "a/b"] {
        let out = Command::new(env!("CARGO_BIN_EXE_tix"))
            .current_dir(tmp.path())
            .args([
                "cloudflare",
                "write-budget",
                "--environment",
                "dev",
                "--namespace",
                &ns,
                "--project",
                "demo",
                "--start",
                "2026-01-01",
                "--end",
                "2026-01-03",
                "--state",
                rel,
                "--graphql-url",
                &url,
                "--now",
                &now.to_string(),
            ])
            .env("CLOUDFLARE_ACCOUNT_ID", "acct-demo")
            .env("CLOUDFLARE_API_TOKEN", "secret-analytics-tok")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "rel={rel} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let full = tmp.path().join(rel);
        assert_eq!(
            fs::metadata(&full).unwrap().permissions().mode() & 0o777,
            0o700,
            "rel={rel}"
        );
    }
    assert_eq!(
        fs::metadata(tmp.path().join("a"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    handle.join().unwrap();
}

#[test]
fn f5_hung_token_delete_times_out_and_prints_unconfirmed_token_id() {
    use std::os::unix::process::CommandExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    let del_marker = root.join("deleting");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"hang-del-tok-123456"}}' ;;
  *"tokens verify"*)
    echo '{{"id":"{tok_id}","status":"inactive"}}' ;;
  *"tokens delete {tok_id} --force"*)
    touch '{marker}'
    sleep 30 ;;
  *) exit 1 ;;
esac
"#,
            marker = del_marker.display()
        ),
    );
    let p = path_with_prefix(&bin);
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ])
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env("PATH", &p)
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if del_marker.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(del_marker.exists(), "cf tokens delete never started");
    let start = std::time::Instant::now();
    let out = child.wait_with_output().unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(15),
        "hung delete took {:?}",
        start.elapsed()
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&tok_id),
        "expected unconfirmed token ID {tok_id} in stderr:\n{stderr}"
    );
    assert!(stderr.contains("Could not confirm revocation"));
}

#[test]
fn f6_b3_sigterm_sighup_and_r2_probe_interrupt_run_cleanup_and_revoke() {
    use std::os::unix::process::CommandExt;
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);

    // SIGTERM and SIGHUP during tokens verify revoke the token.
    for sig in [libc::SIGTERM, libc::SIGHUP] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(
            root.join(".env"),
            format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
        )
        .unwrap();
        let log = root.join("cf.log");
        let marker = root.join("verifying");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"sig-tok-123456"}}' ;;
  *"tokens verify"*)
    touch '{marker}'
    sleep 15 ;;
  *"tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
                log = log.display(),
                marker = marker.display()
            ),
        );
        let p = path_with_prefix(&bin);
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "cloudflare",
                "credentials",
                "terraform",
                "--root",
                root.to_str().unwrap(),
            ])
            .env_remove("CLOUDFLARE_API_TOKEN")
            .env("PATH", &p)
            .process_group(0)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if marker.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(marker.exists());
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        let calls = fs::read_to_string(&log).unwrap_or_default();
        assert!(
            calls.contains(&format!("tokens delete {tok_id} --force")),
            "sig={sig} did not revoke token; calls:\n{calls}"
        );
    }

    // SIGINT during R2 probe PUT runs DELETE probe cleanup AND revokes token.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nR2_STATE_BUCKET=state-bucket\n"),
    )
    .unwrap();
    let cf_log = root.join("cf.log");
    let curl_log = root.join("curl.log");
    let put_marker = root.join("putting");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
echo "$*" >> '{log}'
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers R2 Storage Bucket Item Write","is_selectable":true}}]' ;;
  *"r2 buckets get"*)
    echo '{{"name":"state-bucket","jurisdiction":"default"}}' ;;
  *"domains managed get"*)
    echo '{{"enabled":false}}' ;;
  *"domains custom list"*)
    echo '{{"domains":[]}}' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"r2-int-tok-123456"}}' ;;
  *"tokens delete {tok_id} --force"*)
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
            log = cf_log.display()
        ),
    );
    install_script(
        &bin,
        "curl",
        &format!(
            r#"
cat >/dev/null
echo "$*" >> '{clog}'
case "$*" in
  *"--request PUT"*)
    touch '{marker}'
    sleep 15
    printf '200' ;;
  *"--request DELETE"*)
    printf '204' ;;
  *) exit 1 ;;
esac
"#,
            clog = curl_log.display(),
            marker = put_marker.display()
        ),
    );
    let p = path_with_prefix(&bin);
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "cloudflare",
            "credentials",
            "r2",
            "--root",
            root.to_str().unwrap(),
        ])
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env("PATH", &p)
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if put_marker.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(put_marker.exists(), "curl PUT never started");
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
    }
    let out = child.wait_with_output().unwrap();
    assert_ne!(out.status.code(), Some(0));
    let curl_calls = fs::read_to_string(&curl_log).unwrap_or_default();
    assert!(
        curl_calls.contains("--request DELETE"),
        "R2 probe DELETE cleanup did not run:\n{curl_calls}"
    );
    let cf_calls = fs::read_to_string(&cf_log).unwrap_or_default();
    assert!(
        cf_calls.contains(&format!("tokens delete {tok_id} --force")),
        "R2 token was not revoked after SIGINT:\n{cf_calls}"
    );
}

// ---------------------------------------------------------------------------
// pcr-04 v4 regression tests (G1, G2, G5)
// ---------------------------------------------------------------------------

#[test]
fn g1_multiple_signals_before_cleanup_still_complete_delete() {
    use std::os::unix::process::CommandExt;
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);

    // Case A: HUP + TERM during verify -> healthy delete completes!
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(
            root.join(".env"),
            format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
        )
        .unwrap();
        let verify_marker = root.join("verifying");
        let del_done = root.join("delete_done");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"g1-verify-tok-123456"}}' ;;
  *"tokens verify"*)
    touch '{verify_marker}'
    sleep 15 ;;
  *"tokens delete {tok_id} --force"*)
    sleep 0.25
    touch '{del_done}'
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
                verify_marker = verify_marker.display(),
                del_done = del_done.display(),
            ),
        );
        let p = path_with_prefix(&bin);
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "cloudflare",
                "credentials",
                "terraform",
                "--root",
                root.to_str().unwrap(),
            ])
            .env_remove("CLOUDFLARE_API_TOKEN")
            .env("PATH", &p)
            .process_group(0)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if verify_marker.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(verify_marker.exists());
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGHUP);
            libc::kill(-(child.id() as libc::pid_t), libc::SIGTERM);
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(
            del_done.exists(),
            "HUP+TERM during verify aborted healthy delete; stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Case B: 2x SIGINT during verify (before cleanup starts) -> healthy delete still completes!
    // (2x SIGINT *while* tokens create is still running intentionally escapes create with a warning per G2.)
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(
            root.join(".env"),
            format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
        )
        .unwrap();
        let verify_marker = root.join("verifying");
        let del_done = root.join("delete_done");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"g1-verify2-tok-123456"}}' ;;
  *"tokens verify"*)
    touch '{verify_marker}'
    sleep 15 ;;
  *"tokens delete {tok_id} --force"*)
    sleep 0.25
    touch '{del_done}'
    echo '{{"id":"{tok_id}"}}' ;;
  *) exit 1 ;;
esac
"#,
                verify_marker = verify_marker.display(),
                del_done = del_done.display(),
            ),
        );
        let p = path_with_prefix(&bin);
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "cloudflare",
                "credentials",
                "terraform",
                "--root",
                root.to_str().unwrap(),
            ])
            .env_remove("CLOUDFLARE_API_TOKEN")
            .env("PATH", &p)
            .process_group(0)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if verify_marker.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(verify_marker.exists());
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
        }
        thread::sleep(std::time::Duration::from_millis(150));
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(
            del_done.exists(),
            "2xINT during verify/cleanup aborted healthy delete; stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn g2_hung_create_escapes_on_second_signal_and_warns_token_name() {
    use std::os::unix::process::CommandExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_git_repo_ignoring_env(root);
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let perm_id = "d".repeat(32);
    fs::write(
        root.join(".env"),
        format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
    )
    .unwrap();
    let create_marker = root.join("creating");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin,
        "cf",
        &format!(
            r#"
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    touch '{create_marker}'
    sleep 30 ;;
  *) exit 1 ;;
esac
"#,
            create_marker = create_marker.display(),
        ),
    );
    let p = path_with_prefix(&bin);
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "cloudflare",
            "credentials",
            "terraform",
            "--root",
            root.to_str().unwrap(),
        ])
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env("PATH", &p)
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if create_marker.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(create_marker.exists());
    let start = std::time::Instant::now();
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
    }
    thread::sleep(std::time::Duration::from_millis(100));
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    if child.try_wait().unwrap().is_none() {
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
        }
        let _ = child.wait();
        panic!("hung tokens create ignored second SIGINT");
    }
    let out = child.wait_with_output().unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Tixology local Terraform"),
        "expected token name warning in stderr:\n{stderr}"
    );
}

#[test]
fn g5_cleanup_double_interrupt_escape_and_hung_tokens_get_timeout() {
    use std::os::unix::process::CommandExt;
    let account = "a".repeat(32);
    let zone = "b".repeat(32);
    let tok_id = "c".repeat(32);
    let perm_id = "d".repeat(32);

    // 1. Double-interrupt during hung delete escapes immediately and prints token ID.
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(
            root.join(".env"),
            format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
        )
        .unwrap();
        let del_marker = root.join("deleting");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"esc-del-tok-123456"}}' ;;
  *"tokens verify"*)
    echo '{{"id":"{tok_id}","status":"inactive"}}' ;;
  *"tokens delete {tok_id} --force"*)
    touch '{del_marker}'
    sleep 30 ;;
  *) exit 1 ;;
esac
"#,
                del_marker = del_marker.display(),
            ),
        );
        let p = path_with_prefix(&bin);
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "cloudflare",
                "credentials",
                "terraform",
                "--root",
                root.to_str().unwrap(),
            ])
            .env_remove("CLOUDFLARE_API_TOKEN")
            .env("PATH", &p)
            .process_group(0)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if del_marker.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(del_marker.exists());
        let start = std::time::Instant::now();
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
        }
        thread::sleep(std::time::Duration::from_millis(80));
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "interrupt during cleanup took {:?}",
            start.elapsed()
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains(&tok_id));
    }

    // 2. Hung tokens get (after empty delete response) times out and prints token ID.
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_git_repo_ignoring_env(root);
        fs::write(
            root.join(".env"),
            format!("CLOUDFLARE_ACCOUNT_ID={account}\nDEV_ZONE_ID={zone}\n"),
        )
        .unwrap();
        let get_marker = root.join("getting");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        install_script(
            &bin,
            "cf",
            &format!(
                r#"
case "$*" in
  *"permission-groups list"*)
    echo '[{{"id":"{perm_id}","name":"Workers Scripts Write","is_selectable":true}},{{"id":"{perm_id}","name":"Workers Routes Write","is_selectable":true}}]' ;;
  *"tokens create"*)
    echo '{{"id":"{tok_id}","value":"hang-get-tok-123456"}}' ;;
  *"tokens verify"*)
    echo '{{"id":"{tok_id}","status":"inactive"}}' ;;
  *"tokens delete {tok_id} --force"*)
    exit 0 ;;
  *"tokens get {tok_id}"*)
    touch '{get_marker}'
    sleep 30 ;;
  *) exit 1 ;;
esac
"#,
                get_marker = get_marker.display(),
            ),
        );
        let p = path_with_prefix(&bin);
        let start = std::time::Instant::now();
        let out = tix(
            &[
                "cloudflare",
                "credentials",
                "terraform",
                "--root",
                root.to_str().unwrap(),
            ],
            &[("PATH", &p)],
            &["CLOUDFLARE_API_TOKEN"],
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(15));
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(&tok_id), "stderr:\n{stderr}");
        assert!(stderr.contains("Could not confirm revocation"));
    }
}
