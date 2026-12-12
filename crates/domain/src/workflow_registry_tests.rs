use super::*;

#[test]
fn historical_packages_keep_their_frozen_identity_and_adapters() {
    for (source, iri, digest, contract, intake, other_intake) in [
        (
            include_str!("../../workflow/packages/predetermined-tree.ttl"),
            "https://tixology.dev/workflows/predetermined-tree",
            "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
            "5fe4fc4550931d9ea05fc587e1eab62af1660895f397816fa59b4991379d63f5",
            PHASE_INTAKE,
            SUGGESTION_INTAKE,
        ),
        (
            include_str!("../../workflow/packages/suggestion-pool.ttl"),
            "https://tixology.dev/workflows/suggestion-pool",
            "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36",
            "40e98f610a11dd075aa787999357b6b3bfb8a37a0718803e13c46f67259c8a8c",
            SUGGESTION_INTAKE,
            PHASE_INTAKE,
        ),
    ] {
        let historical = Package::parse_turtle(source).unwrap();
        assert_eq!(historical.id(), iri);
        assert_eq!(historical.version(), "1.0.0");
        assert_eq!(hex_digest(historical.digest()), digest);
        assert_eq!(hex_digest(historical.contract_digest()), contract);
        let family = family_for_digest(digest).unwrap();
        assert_eq!(qualified_family(&historical), Some(family));
        let alternate =
            Package::parse_turtle(&source.replace("1.0.0", "1.0.1+project.canary")).unwrap();
        assert_ne!(alternate.digest(), historical.digest());
        assert_eq!(qualified_family(&alternate), Some(family));
        assert!(family_for_digest(&hex_digest(alternate.digest())).is_none());

        for (transition, supported) in [
            (intake, true),
            (other_intake, false),
            (ENROLL_TRANSITION, true),
            (SUBMIT_TRANSITION, true),
            (ONTOLOGY_APPROVE, true),
            (TECHNICAL_APPROVE, true),
            (
                "https://tixology.dev/workflows/reviewed-build#integrate-transition",
                false,
            ),
            (
                "https://tixology.dev/workflows/reviewed-build#closeout-transition",
                false,
            ),
        ] {
            assert_eq!(
                family.adapter(transition).is_some(),
                supported,
                "{transition}"
            );
        }

        let unqualified = Package::parse_turtle(
            &source
                .replace("1.0.0", "1.0.1+project.canary")
                .replace(iri, "urn:authored"),
        )
        .unwrap();
        assert!(qualified_family(&unqualified).is_none());
    }
}

#[test]
fn project_versions_reserve_a_single_marker_and_label() {
    for version in ["1+project.a", "1.0.1-rc.2+project.canary.2"] {
        assert!(project_version(version), "{version}");
    }
    for version in [
        "1.0.1",
        "v1+project.canary",
        "+project.canary",
        "1+project.",
        "1+project.a+project.b",
        "1+build+project.a",
        "1+Project.canary",
    ] {
        assert!(!project_version(version), "{version}");
    }
    for source in tixology_workflow::OFFICIAL_PACKAGE_SOURCES {
        let official = Package::parse_turtle(source).unwrap();
        assert!(!official.version().contains("+project."));
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn reviewed_preview_registers_only_the_exact_builtin() {
    use crate::workflow_packages::builtin;

    let source = include_str!("../fixtures/role-lease-reviewed-predetermined-tree.ttl");
    let digest = "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
    let parsed = Package::parse_turtle(source).unwrap();
    assert_eq!(hex_digest(parsed.digest()), digest);
    assert_eq!(
        hex_digest(parsed.contract_digest()),
        "105591b5fb72efa093b36bc1d1a941fb89087f2137efbeb6ea16e07bb768dd1d"
    );

    let registered = builtin(digest).unwrap().expect("reviewed preview builtin");
    assert_eq!(registered.package.digest(), parsed.digest());
    let family = qualified_family(&parsed).expect("reviewed preview adapter family");
    assert_ne!(family, AdapterFamily::RolePreview);
    assert!(family.adapter(PHASE_INTAKE).is_some());
    assert!(family.adapter(ENROLL_TRANSITION).is_some());
    assert!(preview_attempt_adapter(Some(family), SUBMIT_TRANSITION));
    assert!(family.adapter(SUBMIT_TRANSITION).is_none());
    for transition in parsed.transitions() {
        let id = transition.id();
        if ![PHASE_INTAKE, ENROLL_TRANSITION, SUBMIT_TRANSITION].contains(&id) {
            assert!(family.adapter(id).is_none(), "{id}");
            assert!(!preview_attempt_adapter(Some(family), id), "{id}");
        }
    }
    let version = parsed.version();
    for variant in [
        source.replace(version, &format!("{version}+project.canary")),
        source.replace("w:activeRoleLease", "w:phaseReady"),
    ] {
        let edited = Package::parse_turtle(&variant).unwrap();
        assert_ne!(edited.digest(), parsed.digest());
        assert!(qualified_family(&edited).is_none());
        assert!(builtin(&hex_digest(edited.digest())).unwrap().is_none());
    }
}

const REWORK_SOURCE: &str = include_str!("../fixtures/role-lease-rework-predetermined-tree.ttl");
const REWORK_DIGEST: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";

#[cfg(feature = "workflow-role-preview")]
#[test]
fn rework_preview_registers_only_the_exact_builtin() {
    use crate::workflow_packages::builtin;

    let parsed = Package::parse_turtle(REWORK_SOURCE).unwrap();
    assert_eq!(hex_digest(parsed.digest()), REWORK_DIGEST);
    assert_eq!(
        hex_digest(parsed.contract_digest()),
        "b6c5b4785251124aa8492506bb256016c51ceefd6b477d8a91dbfc23546ac7fa"
    );
    let registered = builtin(REWORK_DIGEST)
        .unwrap()
        .expect("rework preview builtin");
    let family = qualified_family(&registered.package).expect("rework preview adapter family");
    assert_eq!(family, AdapterFamily::ReworkRolePreview);
    assert!(family_for_digest(REWORK_DIGEST).is_none());
    assert_eq!(role_preview_family(REWORK_DIGEST), Some(family));
    assert!(family.supports_rework());
    for transition in parsed.transitions() {
        let id = transition.id();
        assert_eq!(
            family.adapter(id).is_some(),
            [PHASE_INTAKE, ENROLL_TRANSITION].contains(&id),
            "{id}"
        );
        assert_eq!(
            preview_attempt_adapter(Some(family), id),
            id == SUBMIT_TRANSITION,
            "{id}"
        );
    }

    for variant in [
        REWORK_SOURCE.replace(
            parsed.version(),
            "2.0.0-role-lease-preview.3+project.canary",
        ),
        REWORK_SOURCE.replace("w:reworkAvailable", "w:phaseReady"),
    ] {
        let edited = Package::parse_turtle(&variant).unwrap();
        assert!(qualified_family(&edited).is_none());
        assert!(builtin(&hex_digest(edited.digest())).unwrap().is_none());
    }
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_registry_excludes_rework_preview() {
    assert!(Package::parse_turtle(REWORK_SOURCE).is_err());
    assert!(
        crate::workflow_packages::builtin(REWORK_DIGEST)
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn suggestion_working_fixture_cannot_be_admitted_or_dispatched() {
    use sha2::{Digest, Sha256};

    let fixture =
        include_str!("../../workflow/tests/fixtures/suggestion-pool-lifecycle-working-preview.ttl");
    let relabeled = fixture.replace("0.4.0-working-preview", "0.4.0-working-preview+project.p");
    for (source, expected) in [
        (
            fixture,
            "38eb8535e770c7983321d8a00b6d6e4abf3957c93cb7cb7e8a444b81f571be6f",
        ),
        (
            relabeled.as_str(),
            "cb56a720312d1426ce85221d1dd40428f70788170a88b3f8af1832531f71c09d",
        ),
    ] {
        let package = Package::parse_turtle(source).unwrap();
        let digest = hex_digest(package.digest());
        assert_eq!(digest, expected);
        assert!(!exact_staged_source(&digest, source));
        assert!(StagedProfile::recognize(&digest).is_none());
        assert!(family_for_digest(&digest).is_none());
        assert!(qualified_family(&package).is_none());
    }

    let old = include_str!("../../workflow/packages/suggestion-pool-lifecycle-preview.ttl");
    assert_eq!(
        format!("{:x}", Sha256::digest(old)),
        "040d8076639e248fc37fd98c52edc7819a27a3bcb9731e6b9387ee15dd6ac992"
    );
    let old_package = Package::parse_turtle(old).unwrap();
    let old_digest = hex_digest(old_package.digest());
    assert_eq!(
        old_digest,
        "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4"
    );
    assert!(exact_staged_source(&old_digest, old));
    assert!(StagedProfile::recognize(&old_digest).is_none());
}

#[test]
fn staged_profiles_keep_their_exact_intake_contracts() {
    use tixology_workflow::ArchivedPackage;

    for (source, digest, profile, working_gate) in [
        (
            include_str!("../../workflow/packages/predetermined-tree-lifecycle-preview.ttl"),
            "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13",
            StagedProfile::Phase,
            None,
        ),
        (
            include_str!("../../workflow/packages/predetermined-tree-lifecycle-claim-preview.ttl"),
            "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63",
            StagedProfile::BuilderClaim,
            None,
        ),
        (
            include_str!(
                "../../workflow/packages/predetermined-tree-lifecycle-working-preview.ttl"
            ),
            "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91",
            StagedProfile::Working,
            Some(false),
        ),
    ] {
        let archive = ArchivedPackage::parse_turtle(source).unwrap();
        assert_eq!(hex_digest(&archive.digest), digest);
        assert_eq!(StagedProfile::recognize(digest), Some(profile));
        assert!(exact_staged_source(digest, source));
        assert!(!exact_staged_source(
            digest,
            &format!("{source}\n# changed")
        ));
        assert_eq!(
            profile.intake_transition(),
            "https://tixology.dev/workflows/reviewed-build#accept-phase-transition"
        );
        assert_eq!(
            profile.initial_state(),
            "https://tixology.dev/workflows/reviewed-build#design-scoped"
        );
        #[cfg(feature = "workflow-role-preview")]
        assert_eq!(
            Package::parse_turtle(source).unwrap().initial(),
            profile.initial_state(),
        );
        assert!(
            archive
                .steps
                .iter()
                .any(|step| step.id == profile.intake_transition()
                    && step.from == profile.initial_state())
        );
        assert!(matches!(
            profile.step(PHASE_INTAKE),
            Some((WorkflowAdapter::Phase, 1))
        ));
        assert!(matches!(
            profile.step(ENROLL_TRANSITION),
            Some((WorkflowAdapter::Enrollment, 2))
        ));
        assert!(profile.step(SUGGESTION_INTAKE).is_none());
        assert_eq!(profile.working_approval_gate(), working_gate);
        assert_eq!(
            profile.qualified_on_build(),
            cfg!(feature = "workflow-role-preview")
                && (working_gate.is_none()
                    || option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1")),
        );
    }
    assert!(StagedProfile::recognize(&"f".repeat(64)).is_none());
}

#[test]
fn exact_working_held_successor_has_independent_build_qualification() {
    let source = include_str!(
        "../../workflow/tests/fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl"
    );
    let digest = "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805";
    let package = tixology_workflow::ArchivedPackage::parse_turtle(source).unwrap();
    assert_eq!(hex_digest(&package.digest), digest);
    let profile = StagedProfile::recognize(digest).expect("exact held successor identity");
    assert!(exact_staged_source(digest, source));
    let equivalent = format!("# semantic-equivalent alternate source\n{source}");
    let equivalent_package = tixology_workflow::ArchivedPackage::parse_turtle(&equivalent).unwrap();
    assert_eq!(hex_digest(&equivalent_package.digest), digest);
    assert!(!exact_staged_source(digest, &equivalent));
    assert!(!exact_staged_source(
        StagedProfile::Working.digest(),
        source
    ));
    assert_eq!(profile.working_approval_gate(), Some(false));
    assert!(profile.supports_explicit_integration_hold());
    assert!(!StagedProfile::Working.supports_explicit_integration_hold());
    assert_eq!(
        profile.initial_state(),
        "https://tixology.dev/workflows/reviewed-build#design-scoped"
    );
    assert_eq!(profile.intake_transition(), PHASE_INTAKE);
    assert!(matches!(
        profile.step(PHASE_INTAKE),
        Some((WorkflowAdapter::Phase, 1))
    ));
    assert!(matches!(
        profile.step(ENROLL_TRANSITION),
        Some((WorkflowAdapter::Enrollment, 2))
    ));
    assert_eq!(
        profile.qualified_on_build(),
        cfg!(feature = "workflow-role-preview")
            && option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1")
            && option_env!("TIXOLOGY_LIFECYCLE_HELD_SUCCESSOR") == Some(digest),
    );
}

#[test]
fn suggestion_successor_requires_its_own_exact_build_qualification() {
    let profile = StagedProfile::SuggestionWorking;
    let source = profile.source();
    let package = tixology_workflow::ArchivedPackage::parse_turtle(source.source).unwrap();
    assert_eq!(hex_digest(&package.digest), SUGGESTION_WORKING_DIGEST);
    assert!(exact_staged_source(
        SUGGESTION_WORKING_DIGEST,
        source.source
    ));
    assert!(!exact_staged_source(
        SUGGESTION_WORKING_DIGEST,
        &format!("# semantic-equivalent alternate source\n{}", source.source),
    ));
    assert_eq!(
        profile.qualified_on_build(),
        cfg!(feature = "workflow-role-preview")
            && option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1")
            && option_env!("TIXOLOGY_LIFECYCLE_SUGGESTION_SUCCESSOR")
                == Some(SUGGESTION_WORKING_DIGEST),
    );
    assert!(matches!(
        profile.step(SUGGESTION_INTAKE),
        Some((WorkflowAdapter::Suggestion, 1))
    ));
}

#[test]
fn task_approval_successor_requires_its_own_exact_build_qualification() {
    let profile = StagedProfile::WorkingGatedSuccessor;
    let source = profile.source();
    let archive = tixology_workflow::ArchivedPackage::parse_turtle(source.source).unwrap();
    assert_eq!(hex_digest(&archive.digest), TASK_APPROVAL_SUCCESSOR_DIGEST);
    assert!(exact_staged_source(
        TASK_APPROVAL_SUCCESSOR_DIGEST,
        source.source
    ));
    assert!(!exact_staged_source(
        TASK_APPROVAL_SUCCESSOR_DIGEST,
        &format!("# semantic-equivalent alternate source\n{}", source.source),
    ));
    assert_eq!(
        profile.qualified_on_build(),
        cfg!(feature = "workflow-role-preview")
            && option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1")
            && option_env!("TIXOLOGY_LIFECYCLE_TASK_APPROVAL_SUCCESSOR")
                == Some(TASK_APPROVAL_SUCCESSOR_DIGEST),
    );
    assert_eq!(profile.working_approval_gate(), Some(true));
    assert!(matches!(
        profile.step(PHASE_INTAKE),
        Some((WorkflowAdapter::Phase, 1))
    ));

    let old = include_str!(
        "../../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl"
    );
    let archive = tixology_workflow::ArchivedPackage::parse_turtle(old).unwrap();
    let digest = hex_digest(&archive.digest);
    assert_eq!(
        digest,
        "03353a92c47e6507251edd4fc3a47919b7951cf00cab5382a1df188a998e077b"
    );
    assert!(StagedProfile::recognize(&digest).is_none());
    assert!(!exact_staged_source(&digest, old));
    assert!(family_for_digest(&digest).is_none());
}

fn assert_staged_working_sql(db: &rusqlite::Connection) {
    let rust_profiles: std::collections::BTreeMap<_, _> = StagedProfile::ALL
        .into_iter()
        .filter_map(|profile| {
            profile
                .working_approval_gate()
                .map(|gate| (profile.digest().to_owned(), gate))
        })
        .collect();
    let mut query = db
        .prepare("SELECT digest, approval_gate FROM workflow_working_profiles")
        .unwrap();
    let sql_profiles: std::collections::BTreeMap<String, bool> = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rust_profiles, sql_profiles);
    for guard in [
        "workflow_working_pin_initial_guard",
        "workflow_working_pin_guard",
        "workflow_working_event_guard",
    ] {
        let sql: String = db
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = ?1",
                [guard],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            sql.contains("workflow_working_profile_intakes"),
            "{guard} must use the sealed intake contract"
        );
        for digest in rust_profiles.keys() {
            assert!(!sql.contains(digest), "{guard} hardcodes {digest}");
        }
    }
}

fn assert_staged_working_sql_intakes(db: &rusqlite::Connection) {
    assert_staged_working_sql(db);
    let mut rust_intakes: Vec<_> = StagedProfile::ALL
        .into_iter()
        .filter(|profile| profile.supports_working_roles())
        .map(|profile| {
            let transition = profile.intake_transition();
            let (_, ordinal) = profile.step(transition).expect("working profile intake");
            (
                profile.digest().to_owned(),
                profile.initial_state().to_owned(),
                transition.to_owned(),
                i64::try_from(ordinal).expect("SQL ordinal"),
            )
        })
        .collect();
    rust_intakes.sort_unstable();

    let mut query = db
        .prepare(
            "SELECT digest, initial_state, intake_transition, ordinal
             FROM workflow_working_profile_intakes ORDER BY digest",
        )
        .expect("applied working profile intake registry");
    let sql_intakes = query
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(sql_intakes, rust_intakes);
}

#[test]
fn staged_working_profiles_match_the_migrated_sql_registry() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    for migration in crate::MIGRATIONS {
        db.execute_batch(&format!("BEGIN;\n{migration}\nCOMMIT;"))
            .unwrap();
    }
    let suggestion_binding = db
        .query_row(
            "SELECT p.approval_gate, i.initial_state, i.intake_transition, i.ordinal, c.capability
         FROM workflow_working_profiles p
         JOIN workflow_working_profile_intakes i USING (digest)
         JOIN workflow_working_profile_capabilities c USING (digest)
         WHERE p.digest = ?1",
            [SUGGESTION_WORKING_DIGEST],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .expect("migrated exact suggestion binding");
    assert_eq!(
        suggestion_binding,
        (
            false,
            StagedProfile::SuggestionWorking.initial_state().to_owned(),
            SUGGESTION_INTAKE.to_owned(),
            1_i64,
            "explicit-integration-hold".to_owned()
        )
    );
    assert_staged_working_sql_intakes(&db);
}

#[test]
#[ignore = "requires databases freshly migrated by native SQLite and local workerd"]
fn staged_working_profiles_match_both_live_host_schemas() {
    for key in [
        "TIXOLOGY_QA_NATIVE_PROFILE_DB",
        "TIXOLOGY_QA_WORKERD_PROFILE_DB",
    ] {
        let path = std::env::var_os(key).unwrap_or_else(|| panic!("missing {key}"));
        let db =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        assert_staged_working_sql(&db);
    }
}

#[test]
#[ignore = "requires a database migrated by the host under test"]
fn staged_working_profile_intakes_match_live_host_schema() {
    let path = std::env::var_os("TIXOLOGY_QA_PROFILE_INTAKE_DB")
        .expect("provide the applied host database path");
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert_staged_working_sql_intakes(&db);
}

#[test]
fn phased_coordinator_requires_its_own_exact_build_qualification() {
    let source = include_str!("../../workflow/packages/phased-coordinator.ttl");
    let package = tixology_workflow::ArchivedPackage::parse_turtle(source).unwrap();
    let digest = hex_digest(&package.digest);
    let profile = StagedProfile::recognize(&digest).expect("registered phased coordinator digest");
    assert!(exact_staged_source(&digest, source));
    assert!(!exact_staged_source(
        &digest,
        &format!("# alternate source\n{source}"),
    ));
    assert_eq!(
        profile.qualified_on_build(),
        cfg!(feature = "workflow-role-preview")
            && option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1")
            && option_env!("TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR") == Some(digest.as_str()),
    );
    assert_eq!(profile.working_approval_gate(), Some(false));
    assert!(profile.supports_explicit_integration_hold());
    assert!(matches!(
        profile.step(PHASE_INTAKE),
        Some((WorkflowAdapter::Phase, 1))
    ));
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn merge_recovery_profile_has_independent_proof_evidence() {
    use tixology_workflow::Evidence;
    let profile = StagedProfile::MergeRecovery;
    let source = profile.source();
    let package = Package::parse_turtle(source.source).unwrap();
    assert_eq!(hex_digest(package.digest()), MERGE_RECOVERY_DIGEST);
    assert!(exact_staged_source(MERGE_RECOVERY_DIGEST, source.source));
    assert!(!exact_staged_source(
        MERGE_RECOVERY_DIGEST,
        StagedProfile::Working.source().source
    ));
    assert_eq!(
        profile.qualified_on_build(),
        option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1")
            && option_env!("TIXOLOGY_LIFECYCLE_MERGE_RECOVERY") == Some(MERGE_RECOVERY_DIGEST)
    );
    for (package, expected) in [
        (package, Evidence::VerifiedTaskReplayedIntegration),
        (
            Package::parse_turtle(StagedProfile::Working.source().source).unwrap(),
            Evidence::VerifiedTaskSingleParentIntegration,
        ),
    ] {
        let integrate = package
            .transitions()
            .find(|step| step.id().ends_with("#integrate-transition"))
            .unwrap();
        assert_eq!(integrate.evidence(), &[expected].into_iter().collect());
    }
}
