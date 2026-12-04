use tixology_identity::{spiffe_principal, spiffe_trust_domain};

#[test]
fn spiffe_principal_has_a_stable_project_local_namespace() {
    let id = "spiffe://example.org/agents/w17";
    let principal = spiffe_principal(id, "alpha").unwrap();
    assert_eq!(spiffe_trust_domain(id).unwrap(), "example.org");
    assert_eq!(
        principal,
        "spiffe:d949a95907ea4a2c25326cad698fe131b634425b1abc83a97c9101e9f96af155"
    );
    assert_ne!(principal, spiffe_principal(id, "beta").unwrap());
    assert_ne!(
        principal,
        spiffe_principal("spiffe://example.org/agents/W17", "alpha").unwrap()
    );
}

#[test]
fn spiffe_principal_rejects_malformed_or_noncanonical_spiffe_ids() {
    for id in [
        "https://example.org/agents/w17",
        "spiffe:///x",
        "spiffe://Example.org/x",
        "spiffe://user@example.org/a",
        "spiffe://example.org:443/a",
        "spiffe://example.org/",
        "spiffe://example.org/a//b",
        "spiffe://example.org/a/..",
        "spiffe://example.org/%61",
        "spiffe://example.org/a?q",
        "spiffe://example.org/a#fragment",
    ] {
        assert!(spiffe_principal(id, "alpha").is_err(), "{id}");
    }
}

#[test]
fn a_trust_domain_locator_has_no_workload_principal() {
    let locator = "spiffe://example.org";
    assert_eq!(spiffe_trust_domain(locator).unwrap(), "example.org");
    assert!(spiffe_principal(locator, "alpha").is_err());
}
