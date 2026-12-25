//! Comprehensive tests for `tixology_ci_ops::release_agent` (`AAF-04`).

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt};

use serde_json::Value;
use tixology_ci_ops::{
    CiOpsError, CiResult,
    release_agent::{
        LocalCliInstallEvidence, LocalCliInstaller, PreparedPrHandoff, PublishedReleaseEvidence,
        ReleaseAgentConfigOverrides, ReleaseEligibilityDecision, ReleaseExecutionBackend,
        ReleaseKey, ReleasePrHandoffClient, ReleaseStateStore, ReleaseStepState,
        ReleaseStoreReservation, ReleaseTrackingClient, ReleaseWatchClient, ReleaseWorkItem,
        ReleaseWorkKind, ReleaseWorkflowStatus, ResolvedReleaseAgentConfig,
        enforce_egress_allowlist, evaluate_release_eligibility, resolve_release_agent_config,
        run_release_agent_tick, verify_local_cli_installation,
    },
    release_publish::{
        ALL_PUBLISHED_ASSETS, PRODUCTION_REPOSITORY, PRODUCTION_REPOSITORY_ID, TARGETS,
    },
};
use tixology_config_core::{CliOverrides, merge::resolve_central_config};

fn pk(seed: u8) -> String {
    tixology_identity::public_key(&format!("{:064x}", u64::from(seed))).unwrap()
}

fn peer_keys() -> Vec<(&'static str, String)> {
    vec![
        ("builder", pk(2)),
        ("reviewer", pk(3)),
        ("review_fixer", pk(4)),
        ("detached_integrator", pk(5)),
    ]
}

fn valid_grants() -> Vec<(String, String, Vec<String>)> {
    vec![
        ("task".into(), "/task/".into(), vec!["read".into()]),
        (
            "task".into(),
            "/task/release/".into(),
            vec!["read".into(), "write".into()],
        ),
        (
            "spec".into(),
            "/spec/repository/".into(),
            vec!["read".into()],
        ),
        (
            "history".into(),
            "/history/repository/".into(),
            vec!["read".into()],
        ),
    ]
}

fn resolved_config() -> ResolvedReleaseAgentConfig {
    let toml = r#"
schema_version = 1
[listeners.release_agent]
enabled = true
placement = "localvm"
network_isolation_mode = "localvm-isolated"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
release_mode = "production"
repository = "epiphytic/tixology"
repository_id = 1481722192
max_slots = 1
max_retries = 3
base_branch = "origin/main"
egress_allowlist = ["https://api.github.com", "https://uploads.github.com", "https://tix.dev.epiphytic.org"]
verify_local_cli_install = true
allow_production_deploy = false
"#;
    let central = resolve_central_config(Some(toml), None, &CliOverrides::default())
        .unwrap()
        .config;
    resolve_release_agent_config(&central, &ReleaseAgentConfigOverrides::default()).unwrap()
}

fn sample_item(kind: ReleaseWorkKind) -> ReleaseWorkItem {
    ReleaseWorkItem {
        tag: "v1.52.0".into(),
        commit: "a".repeat(40),
        release_ticket_id: "rel-v1-52-0".into(),
        release_ticket_branch: "/task/release/v1-52-0/".into(),
        revision: 1,
        kind,
        notes_pr_number: Some(812),
        notes_branch: Some("release/v1.52.0".into()),
    }
}

fn full_published_evidence(tag: &str, commit: &str, tag_sha: &str) -> PublishedReleaseEvidence {
    let mut asset_digests = BTreeMap::new();
    for (idx, name) in ALL_PUBLISHED_ASSETS.iter().enumerate() {
        asset_digests.insert((*name).to_owned(), format!("sha256:{:064x}", idx + 1));
    }
    PublishedReleaseEvidence {
        tag: tag.into(),
        tag_sha: tag_sha.into(),
        commit: commit.into(),
        release_id: 77,
        statement_sha256: Some("c".repeat(64)),
        asset_digests,
        attested_targets: TARGETS.iter().map(|s| (*s).to_owned()).collect(),
        provenance_verified: true,
        already_published: false,
    }
}

#[derive(Default)]
struct MockStore {
    completed: bool,
    attempts: u32,
    state: ReleaseStepState,
    waiting_released: bool,
    failures: Vec<String>,
}

impl ReleaseStateStore for MockStore {
    fn reserve(&mut self, _key: &ReleaseKey, _now: u64) -> CiResult<ReleaseStoreReservation> {
        if self.completed {
            return Ok(ReleaseStoreReservation::AlreadyCompleted {
                attempt: self.attempts,
                summary: "already done".into(),
            });
        }
        if self.attempts >= 3 {
            return Ok(ReleaseStoreReservation::RetryCapExceeded {
                tag: "v1.52.0".into(),
                attempts_used: self.attempts,
                max_retries: 3,
            });
        }
        self.attempts += 1;
        Ok(ReleaseStoreReservation::Reserved {
            attempt: self.attempts,
            checkpoints: self.state.clone(),
        })
    }
    fn release_waiting_pr_review(
        &mut self,
        _key: &ReleaseKey,
        state: &ReleaseStepState,
        _now: u64,
    ) -> CiResult<()> {
        self.state = state.clone();
        self.waiting_released = true;
        self.attempts -= 1;
        Ok(())
    }
    fn update_checkpoints(
        &mut self,
        _key: &ReleaseKey,
        state: &ReleaseStepState,
        _now: u64,
    ) -> CiResult<()> {
        self.state = state.clone();
        Ok(())
    }
    fn complete(
        &mut self,
        _key: &ReleaseKey,
        _tag_sha: Option<String>,
        _release_id: Option<i64>,
        _stmt: Option<String>,
        _summary: &str,
        _now: u64,
    ) -> CiResult<()> {
        self.completed = true;
        Ok(())
    }
    fn record_failure(&mut self, _key: &ReleaseKey, code: &str, _now: u64) -> CiResult<()> {
        self.failures.push(code.into());
        Ok(())
    }
}

struct MockWatch {
    passed: bool,
}
impl ReleaseWatchClient for MockWatch {
    fn check_release_workflow(
        &mut self,
        _tag: &str,
        commit: &str,
    ) -> CiResult<ReleaseWorkflowStatus> {
        Ok(ReleaseWorkflowStatus {
            passed: self.passed,
            commit: commit.into(),
            run_id: Some("999".into()),
            detail: "ok".into(),
        })
    }
}

struct MockPrHandoff;
impl ReleasePrHandoffClient for MockPrHandoff {
    fn prepare_and_request_pr_review(
        &mut self,
        _item: &ReleaseWorkItem,
    ) -> CiResult<PreparedPrHandoff> {
        Ok(PreparedPrHandoff {
            pr_number: 812,
            branch: "release/v1.52.0".into(),
            pr_review_request_id: Some("req-1".into()),
        })
    }
}

struct MockBackend {
    result: CiResult<PublishedReleaseEvidence>,
}
impl ReleaseExecutionBackend for MockBackend {
    fn publish_and_verify(
        &mut self,
        _item: &ReleaseWorkItem,
        _prior: &ReleaseStepState,
    ) -> CiResult<PublishedReleaseEvidence> {
        self.result.clone()
    }
}

struct MockInstaller {
    version: String,
    fail: bool,
    calls: usize,
}
impl LocalCliInstaller for MockInstaller {
    fn install_and_verify(
        &mut self,
        tag: &str,
        _commit: &str,
        expected_asset_sha256: &str,
    ) -> CiResult<LocalCliInstallEvidence> {
        self.calls += 1;
        if self.fail {
            return Err(CiOpsError::new("cli_install_failed", "simulated failure"));
        }
        let hex_digest = expected_asset_sha256
            .strip_prefix("sha256:")
            .unwrap_or(expected_asset_sha256)
            .to_owned();
        Ok(LocalCliInstallEvidence {
            tag: tag.into(),
            expected_version: self.version.clone(),
            tix_bin: "/bin/tix".into(),
            tixology_bin: "/bin/tixology".into(),
            tix_version_output: format!("tix {}", self.version),
            tixology_version_output: format!("tixology {}", self.version),
            installed_tix_sha256: Some(hex_digest.clone()),
            installed_tixology_sha256: Some(hex_digest),
        })
    }
}

#[derive(Default)]
struct MockTracker {
    recorded: Vec<Value>,
    closed: Vec<String>,
}
impl ReleaseTrackingClient for MockTracker {
    fn record_release_evidence(
        &mut self,
        _ticket_id: &str,
        _branch: &str,
        evidence: &Value,
    ) -> CiResult<()> {
        self.recorded.push(evidence.clone());
        Ok(())
    }
    fn close_release_ticket(
        &mut self,
        ticket_id: &str,
        _branch: &str,
        _summary: &str,
    ) -> CiResult<()> {
        self.closed.push(ticket_id.into());
        Ok(())
    }
}

#[test]
fn egress_allowlist_and_eligibility_enforce_all_boundaries() {
    let allow = vec![
        "https://api.github.com".into(),
        "https://uploads.github.com".into(),
    ];
    assert!(
        enforce_egress_allowlist("https://api.github.com/repos/epiphytic/tixology", &allow).is_ok()
    );
    assert!(enforce_egress_allowlist("https://evil.example/repos", &allow).is_err());
    assert!(enforce_egress_allowlist("https://user:pass@api.github.com/repos", &allow).is_err());
    assert!(enforce_egress_allowlist("http://api.github.com/repos", &allow).is_err());
    assert!(enforce_egress_allowlist("https://169.254.169.254/latest/meta-data", &allow).is_err());

    let cfg = resolved_config();
    assert_eq!(cfg.repository, PRODUCTION_REPOSITORY);
    assert_eq!(cfg.repository_id, PRODUCTION_REPOSITORY_ID);
    let peers_owned = peer_keys();
    let peers: Vec<(&str, &str)> = peers_owned.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let grants = valid_grants();
    let rel = pk(1);

    assert_eq!(
        evaluate_release_eligibility(
            &cfg,
            &sample_item(ReleaseWorkKind::PublishAndVerify),
            &rel,
            &peers,
            &grants
        ),
        ReleaseEligibilityDecision::Eligible
    );
    // Reject colliding signer.
    assert!(matches!(
        evaluate_release_eligibility(&cfg, &sample_item(ReleaseWorkKind::PublishAndVerify), &pk(3), &peers, &grants),
        ReleaseEligibilityDecision::Refuse { code, .. } if code == "signer_collision"
    ));
    // Reject ordinary delivery task branch.
    let mut bad_item = sample_item(ReleaseWorkKind::PublishAndVerify);
    bad_item.release_ticket_branch = "/task/delivery/t1/".into();
    assert!(matches!(
        evaluate_release_eligibility(&cfg, &bad_item, &rel, &peers, &grants),
        ReleaseEligibilityDecision::Refuse { code, .. } if code == "forbidden_ticket_branch"
    ));
}

#[test]
fn prepare_release_notes_pr_hands_off_without_closeout_or_self_merge() {
    let cfg = resolved_config();
    let peers_owned = peer_keys();
    let peers: Vec<(&str, &str)> = peers_owned.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let mut store = MockStore::default();
    let mut tracker = MockTracker::default();
    let mut installer = MockInstaller {
        version: "1.52.0".into(),
        fail: false,
        calls: 0,
    };
    let out = run_release_agent_tick(
        &cfg,
        &sample_item(ReleaseWorkKind::PrepareReleaseNotesPr),
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: false },
        &mut MockPrHandoff,
        &mut MockBackend {
            result: Err(CiOpsError::new("unexpected", "must not publish")),
        },
        &mut installer,
        &mut tracker,
        &mut store,
        100,
    )
    .unwrap();
    assert_eq!(out.status, "awaiting_pr_review");
    assert!(store.waiting_released);
    assert!(!store.completed);
    assert_eq!(installer.calls, 0);
    assert!(tracker.closed.is_empty());
}

#[test]
fn publish_verify_local_cli_install_and_immutable_retry() {
    let cfg = resolved_config();
    let peers_owned = peer_keys();
    let peers: Vec<(&str, &str)> = peers_owned.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let item = sample_item(ReleaseWorkKind::PublishAndVerify);
    let ev = full_published_evidence(&item.tag, &item.commit, &"b".repeat(40));

    // Attempt 1: CLI install fails -> release NOT closed out, provenance checkpoint retained.
    let mut store = MockStore::default();
    let mut tracker = MockTracker::default();
    let err = run_release_agent_tick(
        &cfg,
        &item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockBackend {
            result: Ok(ev.clone()),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: true,
            calls: 0,
        },
        &mut tracker,
        &mut store,
        100,
    )
    .unwrap_err();
    assert_eq!(err.code, "cli_install_failed");
    assert!(store.state.published && store.state.provenance_verified);
    assert!(!store.state.local_cli_installed);
    assert!(tracker.closed.is_empty());

    // Attempt 2: mismatched CLI version also blocks closeout.
    let err = run_release_agent_tick(
        &cfg,
        &item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockBackend {
            result: Ok(ev.clone()),
        },
        &mut MockInstaller {
            version: "1.51.0".into(),
            fail: false,
            calls: 0,
        },
        &mut tracker,
        &mut store,
        101,
    )
    .unwrap_err();
    assert_eq!(err.code, "cli_version_mismatch");
    assert!(tracker.closed.is_empty());

    // Attempt 3: matching CLI version completes cleanly and records evidence.
    let out = run_release_agent_tick(
        &cfg,
        &item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockBackend { result: Ok(ev) },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut tracker,
        &mut store,
        102,
    )
    .unwrap();
    assert_eq!(out.status, "published_and_verified");
    assert!(out.cli_install_verified);
    assert_eq!(tracker.recorded.len(), 1);
    assert_eq!(tracker.closed, vec!["rel-v1-52-0"]);
    assert!(store.completed);

    // Tampered tag_sha on retry is refused immediately.
    let mut store2 = MockStore::default();
    store2.state.tag_sha = Some("d".repeat(40));
    let tampered = full_published_evidence(&item.tag, &item.commit, &"b".repeat(40));
    let err = run_release_agent_tick(
        &cfg,
        &item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockBackend {
            result: Ok(tampered),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store2,
        200,
    )
    .unwrap_err();
    assert_eq!(err.code, "immutable_release_mismatch");
}

#[test]
fn verify_local_cli_installation_checks_both_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let tix = tmp.path().join("tix");
    let tixology = tmp.path().join("tixology");
    fs::write(&tix, "#!/bin/sh\necho 'tix 1.52.0'\n").unwrap();
    fs::write(&tixology, "#!/bin/sh\necho 'tixology 1.52.0'\n").unwrap();
    fs::set_permissions(&tix, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&tixology, fs::Permissions::from_mode(0o755)).unwrap();

    let ok = verify_local_cli_installation(&tix, &tixology, "v1.52.0").unwrap();
    assert_eq!(ok.expected_version, "1.52.0");
    assert_eq!(ok.tix_version_output, "tix 1.52.0");
    assert_eq!(ok.tixology_version_output, "tixology 1.52.0");

    assert!(verify_local_cli_installation(&tix, &tixology, "v1.53.0").is_err());
    fs::write(&tixology, "#!/bin/sh\necho 'tixology 1.51.0'\n").unwrap();
    assert!(verify_local_cli_installation(&tix, &tixology, "v1.52.0").is_err());
}

#[test]
fn setup_sh_installer_scrubs_env_pins_release_and_checks_sha256() {
    use tixology_ci_ops::process::sha256_hex;
    use tixology_ci_ops::release_agent::SetupShLocalCliInstaller;

    let tmp = tempfile::tempdir().unwrap();
    let install_dir = tmp.path().join("bin");
    fs::create_dir_all(&install_dir).unwrap();
    let script = tmp.path().join("setup.sh");
    let body = r#"#!/bin/sh
set -eu
if [ -n "${TIX_TRUST_POLICY_FILE:-}" ]; then
  echo "leaked TIX_TRUST_POLICY_FILE" >&2
  exit 9
fi
if [ "${TIX_EXPECTED_RELEASE_TAG:-}" != "v1.52.0" ]; then
  echo "missing tag" >&2
  exit 10
fi
if [ "${TIX_EXPECTED_RELEASE_COMMIT:-}" != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]; then
  echo "missing commit" >&2
  exit 11
fi
printf '#!/bin/sh\nif [ "$0" = "%s/tix" ]; then echo "tix 1.52.0"; else echo "tixology 1.52.0"; fi\n' "$TIX_INSTALL_DIR" > "$TIX_INSTALL_DIR/tix"
cp "$TIX_INSTALL_DIR/tix" "$TIX_INSTALL_DIR/tixology"
chmod 755 "$TIX_INSTALL_DIR/tix" "$TIX_INSTALL_DIR/tixology"
"#;
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    // SAFETY: unit test runs scoped check verifying SetupShLocalCliInstaller clears env.
    unsafe {
        std::env::set_var("TIX_TRUST_POLICY_FILE", "/tmp/evil-trust-policy.toml");
    }
    let mut installer = SetupShLocalCliInstaller {
        setup_script: script,
        install_dir: install_dir.clone(),
    };
    // Run once with wrong digest -> fails with cli_digest_mismatch (env check already passed!).
    let err = installer
        .install_and_verify("v1.52.0", &"a".repeat(40), &"0".repeat(64))
        .unwrap_err();
    assert_eq!(err.code, "cli_digest_mismatch");

    // Hash the installed binary and run again with the matching digest -> succeeds.
    let actual_sha = sha256_hex(&fs::read(install_dir.join("tix")).unwrap());
    let ev = installer
        .install_and_verify("v1.52.0", &"a".repeat(40), &actual_sha)
        .unwrap();
    assert_eq!(
        ev.installed_tix_sha256.as_deref(),
        Some(actual_sha.as_str())
    );
    assert_eq!(
        ev.installed_tixology_sha256.as_deref(),
        Some(actual_sha.as_str())
    );
}

#[test]
fn eligibility_rejects_flag_like_ticket_id() {
    let cfg = resolved_config();
    let owned_peers = peer_keys();
    let peers: Vec<(&str, &str)> = owned_peers.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let mut item = sample_item(ReleaseWorkKind::PublishAndVerify);
    item.release_ticket_id = "--help".into();
    let decision = evaluate_release_eligibility(&cfg, &item, &pk(1), &peers, &valid_grants());
    assert!(matches!(
        decision,
        ReleaseEligibilityDecision::Refuse { code, .. } if code == "invalid_ticket_id"
    ));
}

#[test]
fn waiting_for_workflow_does_not_burn_retries_and_recovers_cleanly() {
    let cfg = resolved_config();
    let owned_peers = peer_keys();
    let peers: Vec<(&str, &str)> = owned_peers.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let item = sample_item(ReleaseWorkKind::VerifyWorkflowRelease);
    let mut store = MockStore::default();
    let mut tracker = MockTracker::default();
    let ev = full_published_evidence(&item.tag, &item.commit, &"b".repeat(40));

    struct MockWfBackend {
        ev: PublishedReleaseEvidence,
    }
    impl ReleaseExecutionBackend for MockWfBackend {
        fn publish_and_verify(
            &mut self,
            _item: &ReleaseWorkItem,
            _prior: &ReleaseStepState,
        ) -> CiResult<PublishedReleaseEvidence> {
            Err(CiOpsError::new("unexpected", "should verify workflow"))
        }
        fn verify_workflow_release(
            &mut self,
            _item: &ReleaseWorkItem,
            _prior: &ReleaseStepState,
        ) -> CiResult<PublishedReleaseEvidence> {
            Ok(self.ev.clone())
        }
    }

    let mut wf_ev = ev;
    wf_ev.statement_sha256 = None;
    wf_ev.asset_digests.remove("statement.json");

    // NS1: 5 waiting ticks must NOT burn retry attempts.
    for tick in 0..5 {
        let out = run_release_agent_tick(
            &cfg,
            &item,
            &pk(1),
            &peers,
            &valid_grants(),
            &mut MockWatch { passed: false },
            &mut MockPrHandoff,
            &mut MockWfBackend { ev: wf_ev.clone() },
            &mut MockInstaller {
                version: "1.52.0".into(),
                fail: false,
                calls: 0,
            },
            &mut tracker,
            &mut store,
            300 + tick,
        )
        .unwrap();
        assert_eq!(out.status, "waiting_for_workflow");
        assert_eq!(store.attempts, 0);
        assert!(store.failures.is_empty());
    }

    // 6th tick passes and completes VerifyWorkflowRelease cleanly.
    let out = run_release_agent_tick(
        &cfg,
        &item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend { ev: wf_ev },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut tracker,
        &mut store,
        310,
    )
    .unwrap();
    assert_eq!(out.status, "published_and_verified");
    assert!(store.completed);
    assert_eq!(store.attempts, 1);
}

#[test]
fn prepare_release_notes_pr_reports_honest_status_without_fabricated_receipt() {
    struct HonestPrHandoff;
    impl ReleasePrHandoffClient for HonestPrHandoff {
        fn prepare_and_request_pr_review(
            &mut self,
            _item: &ReleaseWorkItem,
        ) -> CiResult<PreparedPrHandoff> {
            Ok(PreparedPrHandoff {
                pr_number: 812,
                branch: "release/v1.52.0".into(),
                pr_review_request_id: None,
            })
        }
    }
    let cfg = resolved_config();
    let owned_peers = peer_keys();
    let peers: Vec<(&str, &str)> = owned_peers.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let item = sample_item(ReleaseWorkKind::PrepareReleaseNotesPr);
    let mut store = MockStore::default();
    let out = run_release_agent_tick(
        &cfg,
        &item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut HonestPrHandoff,
        &mut MockBackend {
            result: Err(CiOpsError::new("unused", "unused")),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store,
        400,
    )
    .unwrap();
    assert_eq!(out.status, "pr_opened_awaiting_review_dispatch");
    assert!(out.summary.contains("awaiting Check::PrReview dispatch"));
    assert_eq!(store.state.pr_review_request_id, None);
    assert_eq!(store.attempts, 0);
}

#[test]
fn switching_work_kind_is_rejected_in_both_directions() {
    let cfg = resolved_config();
    let owned_peers = peer_keys();
    let peers: Vec<(&str, &str)> = owned_peers.iter().map(|(r, k)| (*r, k.as_str())).collect();
    let ev = full_published_evidence("v1.52.0", &"a".repeat(40), &"b".repeat(40));

    struct MockWfBackend {
        ev: PublishedReleaseEvidence,
    }
    impl ReleaseExecutionBackend for MockWfBackend {
        fn publish_and_verify(
            &mut self,
            _item: &ReleaseWorkItem,
            _prior: &ReleaseStepState,
        ) -> CiResult<PublishedReleaseEvidence> {
            Ok(self.ev.clone())
        }
        fn verify_workflow_release(
            &mut self,
            _item: &ReleaseWorkItem,
            _prior: &ReleaseStepState,
        ) -> CiResult<PublishedReleaseEvidence> {
            let mut wf = self.ev.clone();
            wf.statement_sha256 = None;
            wf.asset_digests.remove("statement.json");
            Ok(wf)
        }
    }

    // Order 1: VerifyWorkflowRelease (fails at installer) -> PublishAndVerify must be refused.
    let mut store1 = MockStore::default();
    let wf_item = sample_item(ReleaseWorkKind::VerifyWorkflowRelease);
    let err1 = run_release_agent_tick(
        &cfg,
        &wf_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend { ev: ev.clone() },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: true,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store1,
        500,
    )
    .unwrap_err();
    assert_eq!(err1.code, "cli_install_failed");
    assert_eq!(
        store1.state.work_kind.as_deref(),
        Some("verify_workflow_release")
    );

    let pub_item = sample_item(ReleaseWorkKind::PublishAndVerify);
    let err_switch_1 = run_release_agent_tick(
        &cfg,
        &pub_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend { ev: ev.clone() },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store1,
        501,
    )
    .unwrap_err();
    assert_eq!(err_switch_1.code, "work_kind_mismatch");

    // Order 2: PublishAndVerify (failed) -> VerifyWorkflowRelease must be refused.
    let mut store2 = MockStore::default();
    let err2 = run_release_agent_tick(
        &cfg,
        &pub_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend { ev: ev.clone() },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: true,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store2,
        510,
    )
    .unwrap_err();
    assert_eq!(err2.code, "cli_install_failed");
    assert_eq!(
        store2.state.work_kind.as_deref(),
        Some("publish_and_verify")
    );

    let err_switch_2 = run_release_agent_tick(
        &cfg,
        &wf_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: false },
        &mut MockPrHandoff,
        &mut MockWfBackend { ev },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store2,
        511,
    )
    .unwrap_err();
    assert_eq!(err_switch_2.code, "work_kind_mismatch");
}

#[test]
fn prepare_release_notes_pr_does_not_lock_tag_kind_or_commit() {
    let cfg = resolved_config();
    let owned_peers = peer_keys();
    let peers: Vec<(&str, &str)> = owned_peers.iter().map(|(r, k)| (*r, k.as_str())).collect();

    struct MockWfBackend {
        ev: PublishedReleaseEvidence,
    }
    impl ReleaseExecutionBackend for MockWfBackend {
        fn publish_and_verify(
            &mut self,
            _item: &ReleaseWorkItem,
            _prior: &ReleaseStepState,
        ) -> CiResult<PublishedReleaseEvidence> {
            Ok(self.ev.clone())
        }
        fn verify_workflow_release(
            &mut self,
            _item: &ReleaseWorkItem,
            _prior: &ReleaseStepState,
        ) -> CiResult<PublishedReleaseEvidence> {
            let mut wf = self.ev.clone();
            wf.statement_sha256 = None;
            wf.asset_digests.remove("statement.json");
            Ok(wf)
        }
    }

    // 1. PrepareReleaseNotesPr (base commit) -> VerifyWorkflowRelease (later merge commit) succeeds.
    let mut store1 = MockStore::default();
    let mut prep_item = sample_item(ReleaseWorkKind::PrepareReleaseNotesPr);
    prep_item.commit = "1".repeat(40);
    let out_prep = run_release_agent_tick(
        &cfg,
        &prep_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend {
            ev: full_published_evidence(&prep_item.tag, &"2".repeat(40), &"b".repeat(40)),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store1,
        600,
    )
    .unwrap();
    assert_eq!(out_prep.status, "awaiting_pr_review");
    assert_eq!(store1.state.work_kind, None);

    let mut wf_item = sample_item(ReleaseWorkKind::VerifyWorkflowRelease);
    wf_item.commit = "2".repeat(40);
    let out_wf = run_release_agent_tick(
        &cfg,
        &wf_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend {
            ev: full_published_evidence(&wf_item.tag, &wf_item.commit, &"b".repeat(40)),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store1,
        601,
    )
    .unwrap();
    assert_eq!(out_wf.status, "published_and_verified");
    assert_eq!(
        store1.state.work_kind.as_deref(),
        Some("verify_workflow_release")
    );

    // 2. PrepareReleaseNotesPr (base commit) -> PublishAndVerify (later merge commit) succeeds.
    let mut store2 = MockStore::default();
    let _ = run_release_agent_tick(
        &cfg,
        &prep_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend {
            ev: full_published_evidence(&prep_item.tag, &"3".repeat(40), &"c".repeat(40)),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store2,
        610,
    )
    .unwrap();
    assert_eq!(store2.state.work_kind, None);

    let mut pub_item = sample_item(ReleaseWorkKind::PublishAndVerify);
    pub_item.commit = "3".repeat(40);
    let out_pub = run_release_agent_tick(
        &cfg,
        &pub_item,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend {
            ev: full_published_evidence(&pub_item.tag, &pub_item.commit, &"c".repeat(40)),
        },
        &mut MockInstaller {
            version: "1.52.0".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store2,
        611,
    )
    .unwrap();
    assert_eq!(out_pub.status, "published_and_verified");
    assert_eq!(
        store2.state.work_kind.as_deref(),
        Some("publish_and_verify")
    );

    // 3. Failed PrepareReleaseNotesPr (e.g. prepare_tag_mismatch on v9.9.9) does NOT lock v9.9.9.
    struct FailingPrep;
    impl ReleasePrHandoffClient for FailingPrep {
        fn prepare_and_request_pr_review(
            &mut self,
            _item: &ReleaseWorkItem,
        ) -> CiResult<PreparedPrHandoff> {
            Err(CiOpsError::new("prepare_tag_mismatch", "mismatch"))
        }
    }
    let mut store3 = MockStore::default();
    let mut bad_tag_prep = sample_item(ReleaseWorkKind::PrepareReleaseNotesPr);
    bad_tag_prep.tag = "v9.9.9".into();
    bad_tag_prep.commit = "4".repeat(40);
    let err = run_release_agent_tick(
        &cfg,
        &bad_tag_prep,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut FailingPrep,
        &mut MockWfBackend {
            ev: full_published_evidence("v9.9.9", &"5".repeat(40), &"d".repeat(40)),
        },
        &mut MockInstaller {
            version: "9.9.9".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store3,
        620,
    )
    .unwrap_err();
    assert_eq!(err.code, "prepare_tag_mismatch");
    assert_eq!(store3.state.work_kind, None);

    let mut later_pub = sample_item(ReleaseWorkKind::PublishAndVerify);
    later_pub.tag = "v9.9.9".into();
    later_pub.commit = "5".repeat(40);
    let out_later = run_release_agent_tick(
        &cfg,
        &later_pub,
        &pk(1),
        &peers,
        &valid_grants(),
        &mut MockWatch { passed: true },
        &mut MockPrHandoff,
        &mut MockWfBackend {
            ev: full_published_evidence("v9.9.9", &"5".repeat(40), &"d".repeat(40)),
        },
        &mut MockInstaller {
            version: "9.9.9".into(),
            fail: false,
            calls: 0,
        },
        &mut MockTracker::default(),
        &mut store3,
        621,
    )
    .unwrap();
    assert_eq!(out_later.status, "published_and_verified");
}
