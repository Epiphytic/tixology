mod common;
use common::{Project, pubkey};
use serde_json::{Value, json};

fn task(p: &Project, id: &str, scope: &str, title: &str, document: Value) {
    p.check(
        1, "POST", "/nodes",
        Some(json!({"id":id,"path":format!("/task/{scope}/{id}/"),"title":title,"document":document})),
        201,
    );
}

fn lookup(p: &Project, actor: u8, body: Value) -> Value {
    p.check(actor, "POST", "/tasks/duplicates", Some(body), 200)
}

fn item_ids(result: &Value) -> Vec<&str> {
    result["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

fn kinds(result: &Value, id: &str) -> Vec<String> {
    result["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn ranked_duplicates_use_exact_metadata_and_stable_text_reasons() {
    let p = Project::new();
    p.bootstrap();
    let ext = json!([{"relation":"trackedAs","target":"https://example.test/issues/731","label":"tracker"}]);
    let title = "Quartz cache decoder rejects encrypted header";
    let source = json!({"externalReferences":ext,"error_signature":"WIRE-731","files":["src/cache.rs"],
        "affected":{"capabilities":["urn:fixture:cache"]},
        "description":"Encrypted header validation drops bytes during decoder restart"});
    task(&p, "subject", "public", title, source.clone());
    for id in ["a-reference", "b-reference"] {
        task(
            &p,
            id,
            "public",
            "A wholly dissimilar tracked issue",
            json!({"externalReferences":ext}),
        );
    }
    task(
        &p,
        "signature",
        "public",
        "Something disconnected",
        json!({"error_signature":"WIRE-731"}),
    );
    task(
        &p,
        "title",
        "public",
        "QUARTZ, cache decoder rejects encrypted-header!",
        json!({}),
    );
    task(
        &p,
        "text",
        "public",
        "Investigate startup",
        json!({"description":"Encrypted header validation drops bytes during decoder restart"}),
    );
    task(
        &p,
        "context",
        "public",
        "Retune module defaults",
        json!({"files":["src/cache.rs"],"affected":{"capabilities":["urn:fixture:cache"]}}),
    );
    task(
        &p,
        "weak",
        "public",
        "Review changes",
        json!({"files":["src/cache.rs"],"description":"encrypted"}),
    );
    task(&p, "unrelated", "public", "Review changes", json!({}));
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"spec","path":"/spec/public/spec/","title":"Cache spec"})),
        201,
    );
    for from in ["subject", "context"] {
        p.check(
            1,
            "POST",
            "/edges",
            Some(json!({"from_id":from,"to_id":"spec","kind":"references"})),
            201,
        );
    }

    let result = lookup(&p, 1, json!({"ticket":"subject","limit":20}));
    assert_eq!(result["version"], 1);
    assert_eq!(
        item_ids(&result)[..3],
        ["a-reference", "b-reference", "signature"],
        "{result}"
    );
    assert!(kinds(&result, "a-reference").contains(&"external_reference".into()));
    assert!(kinds(&result, "signature").contains(&"error_signature".into()));
    assert!(kinds(&result, "title").contains(&"normalized_title".into()));
    assert!(kinds(&result, "text").contains(&"similar_text".into()));
    assert_eq!(
        kinds(&result, "context"),
        ["shared_file", "shared_capability", "shared_specification"]
    );
    assert!(!item_ids(&result).contains(&"weak") && !item_ids(&result).contains(&"unrelated"));
    assert_eq!(
        lookup(&p, 1, json!({"ticket":"subject","limit":20})),
        result
    );
    let preview = lookup(&p, 1, json!({"proposed":{"title":title,"document":source}}));
    assert!(item_ids(&preview).contains(&"subject"));
}

#[test]
fn hidden_sources_and_candidates_cannot_change_any_visible_result() {
    let p = Project::new();
    p.bootstrap();
    p.check(1,"POST","/grants",Some(json!({
      "id":"reader","recipient":pubkey(2),"parent_id":"root-task","branch":"/task/public/","actions":["read"]
    })),201);
    for id in ["subject", "peer"] {
        task(
            &p,
            id,
            "public",
            "Quartz decoder drops encrypted headers",
            json!({"error_signature":"WIRE-731"}),
        );
    }
    let query = json!({"ticket":"subject","limit":1});
    let before = lookup(&p, 2, query.clone());
    assert_eq!(item_ids(&before), ["peer"]);
    assert_eq!(before["truncated"], false);
    task(
        &p,
        "private",
        "hidden",
        "Quartz decoder drops encrypted headers",
        json!({"error_signature":"WIRE-731"}),
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"secret-spec","path":"/spec/private/spec/","title":"Secret"})),
        201,
    );
    for from in ["subject", "peer"] {
        p.check(
            1,
            "POST",
            "/edges",
            Some(json!({"from_id":from,"to_id":"secret-spec","kind":"references"})),
            201,
        );
    }
    assert_eq!(lookup(&p, 2, query), before);
    p.check(
        2,
        "POST",
        "/tasks/duplicates",
        Some(json!({"ticket":"private"})),
        404,
    );
    p.check(
        2,
        "POST",
        "/tasks/duplicates",
        Some(json!({"ticket":"absent"})),
        404,
    );
}

#[test]
fn resolution_matches_are_readable_and_closed_candidates_are_opt_in() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "retired", "public", "Old parser request", json!({}));
    task(
        &p,
        "replacement",
        "public",
        "Different CLI project",
        json!({}),
    );
    p.check(
        1,
        "POST",
        "/tasks/retired/resolve",
        Some(json!({
            "expected_version":1,"outcome":"superseded","target":"replacement",
            "reason":"Maintainer verified a replacement", "evidence":["urn:fixture:duplicate"]
        })),
        200,
    );
    let prior = lookup(&p, 1, json!({"ticket":"retired"}));
    assert_eq!(item_ids(&prior), ["replacement"]);
    assert_eq!(kinds(&prior, "replacement"), ["recorded_resolution"]);
    assert!(item_ids(&lookup(&p, 1, json!({"ticket":"replacement"}))).is_empty());
    let reverse = lookup(
        &p,
        1,
        json!({"ticket":"replacement","include_completed":true}),
    );
    assert_eq!(item_ids(&reverse), ["retired"]);
    assert_eq!(reverse["matches"][0]["status"], "resolved");
}

#[test]
fn exact_projection_tracks_updates_completion_and_query_validation() {
    let p = Project::new();
    p.bootstrap();
    task(
        &p,
        "subject",
        "public",
        "Rare decoder envelope",
        json!({"error_signature":"E-731"}),
    );
    task(
        &p,
        "peer",
        "public",
        "Different item completely",
        json!({"error_signature":"E-730"}),
    );
    let query = json!({"ticket":"subject"});
    assert!(item_ids(&lookup(&p, 1, query.clone())).is_empty());
    p.check(
        1,
        "PUT",
        "/nodes/peer",
        Some(json!({"expected_version":1,"document":{"error_signature":"E-731"}})),
        200,
    );
    assert_eq!(item_ids(&lookup(&p, 1, query.clone())), ["peer"]);
    let lease = p.check(
        1,
        "POST",
        "/tasks/peer/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/peer/complete",
        Some(json!({"token":lease["token"],"revision":lease["revision"]})),
        200,
    );
    assert!(item_ids(&lookup(&p, 1, query)).is_empty());
    assert_eq!(
        item_ids(&lookup(
            &p,
            1,
            json!({"ticket":"subject","include_completed":true})
        )),
        ["peer"]
    );
    for invalid in [
        json!({}),
        json!({"ticket":"subject","limit":51}),
        json!({"ticket":"subject","proposed":{"title":"Different"}}),
        json!({"proposed":{"title":"   "}}),
    ] {
        p.check(1, "POST", "/tasks/duplicates", Some(invalid), 400);
    }
}

#[test]
#[ignore = "requires the source-built TIXOLOGY_TEST_CLI"]
fn duplicate_cli_reads_ranked_suggestions_and_proposed_stdin() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let p = Project::new();
    p.bootstrap();
    for (id, title) in [
        ("subject", "Rare decoder envelope"),
        ("peer", "Different item completely"),
    ] {
        task(&p, id, "public", title, json!({"error_signature":"E-731"}));
    }
    let (origin, project) = p.0.split_once("/projects/").unwrap();
    let invoke = |args: &[&str], stdin: &str| {
        let binary = std::env::var_os("TIXOLOGY_TEST_CLI").unwrap();
        let mut child = Command::new(binary)
            .env_clear()
            .env("HOME", "/nonexistent-tix-duplicates-test")
            .env("TIXOLOGY_ORIGIN", origin)
            .env("TIXOLOGY_PROJECT", project)
            .env("TIXOLOGY_SECRET_KEY", common::key(1))
            .current_dir(std::env::temp_dir())
            .args(["duplicates"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let result = invoke(&["subject", "--json", "--limit", "1"], "");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        item_ids(&serde_json::from_slice(&result.stdout).unwrap()),
        ["peer"]
    );
    let plain = invoke(&["subject"], "");
    assert!(
        plain.status.success()
            && String::from_utf8_lossy(&plain.stdout).contains("error signature")
    );
    let draft = invoke(
        &["--proposed", "-", "--json"],
        r#"{"title":"other text","document":{"error_signature":"E-731"}}"#,
    );
    assert!(draft.status.success(), "{draft:?}");
    assert_eq!(
        item_ids(&serde_json::from_slice(&draft.stdout).unwrap()),
        ["peer", "subject"]
    );
    assert_eq!(invoke(&["--json"], "").status.code(), Some(2));
}

#[test]
#[ignore = "profile signed duplicate candidate lookups separately"]
fn duplicate_search_profile() {
    use std::time::Instant;
    let p = Project::new();
    p.bootstrap();
    for start in [0, 250, 500, 750, 1000, 1250] {
        let records: Vec<_> = (start..start + 250)
            .map(|i| {
                json!({"id":format!("item-{i:04}"),"title":format!("Profile decoder framing context {i}"),
                "status":"open","description":"Independent indexed ticket."})
            })
            .collect();
        p.check(
            1,
            "POST",
            "/imports",
            Some(json!({"format":"beads","source":"fixture",
            "destination":"/task/public/background/","content":json!(records).to_string()})),
            200,
        );
    }
    task(
        &p,
        "subject",
        "public",
        "Parallel envelope decoder drops framing",
        json!({"error_signature":"E-PROFILE","files":["src/framing.rs"]}),
    );
    for i in 0..70 {
        task(
            &p,
            &format!("signal-{i:03}"),
            "public",
            "Different exact matching incident",
            json!({"error_signature":"E-PROFILE"}),
        );
    }
    let mut times = Vec::new();
    for _ in 0..10 {
        let start = Instant::now();
        let result = lookup(&p, 1, json!({"ticket":"subject","limit":10}));
        times.push(start.elapsed().as_micros());
        assert_eq!(item_ids(&result).len(), 10);
        assert_eq!(item_ids(&result)[0], "signal-000");
        assert_eq!(result["truncated"], true);
    }
    times.sort_unstable();
    println!(
        "duplicate candidates: 1571 readable tickets, 70 same-key matches, cap 64, 10 signed lookups, median={} us, max={} us",
        times[times.len() / 2],
        times[times.len() - 1]
    );
}
