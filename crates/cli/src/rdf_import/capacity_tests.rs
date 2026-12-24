use super::*;
use clap::Parser;

#[test]
fn check_is_distinct_from_local_preflight() {
    let args = [
        "tix", "import", "turtle", "/spec/", "sample", "-", "--check",
    ];
    crate::Options::try_parse_from(args).unwrap();
    assert!(crate::Options::try_parse_from(args.into_iter().chain(["--preflight"])).is_err());
}

fn fixture() -> (StagedImport, Value) {
    let turtle = PreparedTurtle::pack(&"<urn:s> <urn:p> <urn:o> .\n".repeat(257), None).unwrap();
    (
        StagedImport::new(
            json!({"destination":"/spec/","source":"sample"}),
            turtle,
            None,
        )
        .unwrap(),
        json!({"max_parts":2,"max_bytes":32000,"max_part_bytes":30000,"max_statements":256,
    "source_checksum":{"profile":"tix-rdf-committed-parts-v1"}}),
    )
}

#[test]
fn check_reports_overflow_without_writing_or_adding_current_to_replacement() {
    let (upload, cap) = fixture();
    let line = "<urn:s> <urn:p> <urn:o> .\n";
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(line));
    let mut calls = vec![];
    let report = upload
        .check_capacity(&cap, |request| {
            calls.push(request.route.clone());
            let mut v = json!({"destination":"/spec/","source":"sample","version":2});
            match request.route.as_str() {
                "/imports/rdf-stage/version" => {}
                "/imports/rdf-stage/checksum" => {
                    v["state"] = json!("verified");
                    v["parts"] = json!([digest]);
                }
                "/imports/rdf-stage/checksum/part" => {
                    v["part"] = json!(0);
                    v["turtle"] = json!(line);
                    v["sha256"] = json!(digest);
                }
                _ => panic!(),
            }
            Ok(v)
        })
        .unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(report["current"]["statements"], 1);
    assert_eq!(report["current"]["bytes"], line.len());
    assert_eq!(report["candidate"]["parts"], 2);
    assert_eq!(report["candidate"]["statements"], 257);
    assert_eq!(report["remaining"]["statements"], -1);
    assert_eq!(report["remaining"]["parts"], 0);
    assert_eq!(report["fits"], false);
}

#[test]
fn check_withheld_current_does_not_imply_empty() {
    let (upload, cap) = fixture();
    let report = upload
        .check_capacity(&cap, |request| match request.route.as_str() {
            "/imports/rdf-stage/version" => Ok(json!({"version":1})),
            "/imports/rdf-stage/checksum" => Err(failure("HTTP 404 not found")),
            _ => panic!(),
        })
        .unwrap();
    assert!(report["current"].is_null());
    assert_eq!(report["current_version"], 1);
}

#[test]
fn check_does_not_trust_substituted_part_bytes() {
    let (upload, cap) = fixture();
    let hash = "a".repeat(64);
    let err = upload
        .check_capacity(&cap, |request| {
            let mut v = json!({"destination":"/spec/","source":"sample","version":2});
            match request.route.as_str() {
                "/imports/rdf-stage/version" => {}
                "/imports/rdf-stage/checksum" => {
                    v["state"] = json!("verified");
                    v["parts"] = json!([hash]);
                }
                "/imports/rdf-stage/checksum/part" => {
                    v["part"] = json!(0);
                    v["turtle"] = json!("");
                    v["sha256"] = json!(hash);
                }
                _ => panic!(),
            }
            Ok(v)
        })
        .unwrap_err();
    assert!(err.1.to_string().contains("invalid committed RDF checksum"));
}

#[test]
fn check_profiles_full_statement_budget() {
    let raw = "<urn:s> <urn:p> <urn:o> .\n".repeat(20480);
    let (mut upload, mut cap) = fixture();
    cap["max_statements"] = json!(20480);
    cap["max_parts"] = json!(128);
    cap["max_bytes"] = json!(5242880);
    let start = std::time::Instant::now();
    upload.turtle = PreparedTurtle::pack(&raw, None).unwrap();
    upload.turtle.verify_spool().unwrap();
    let report = upload
        .check_capacity(&cap, |request| {
            assert_eq!(request.route, "/imports/rdf-stage/version");
            Ok(json!({"version":0}))
        })
        .unwrap();
    eprintln!("checked 20480 statements in {:?}", start.elapsed());
    assert_eq!(report["fits"], true);
    assert_eq!(report["remaining"]["statements"], 0);
    assert_eq!(report["remaining"]["parts"], 48);
    assert_eq!(report["current"]["parts"], 0);
}

#[test]
fn continuation_rejects_version_changes_and_never_retries_uncertain_commits() {
    for stale in [true, false] {
        let id = "a".repeat(64);
        let mut steps = 0;
        let mut commits = 0;
        let err = publish_stage(&id, 4, 1, &json!("name"), true, |request| {
            if request.route.ends_with("/commit") {
                commits += 1;
                return Err(unknown_outcome("dropped"));
            }
            steps += 1;
            assert_eq!(request.route, format!("{ROUTE}/{id}/advance"));
            let done = steps == VALIDATION_WINDOW + 1;
            let version = if done && stale { 5 } else { 4 };
            Ok(json!({"id":id,"state":"staged","version":version,"missing":[],"validated":done}))
        })
        .unwrap_err();
        assert_eq!(
            (steps, commits, err.0),
            (VALIDATION_WINDOW + 1, usize::from(!stale), 3)
        );
    }
}
