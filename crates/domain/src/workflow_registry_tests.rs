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
