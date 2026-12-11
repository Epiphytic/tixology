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
    use crate::workflow_lifecycle_admission::exact_lifecycle_source;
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
        assert!(!exact_lifecycle_source(&digest, source));
        assert!(!staged_lifecycle_digest(&digest));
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
    assert!(exact_lifecycle_source(&old_digest, old));
    assert!(!staged_lifecycle_digest(&old_digest));
}
