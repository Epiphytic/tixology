use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};
use tixology::rdf::packing::MAX_PART_BYTES;

const BASE: &str = "https://example.test/doc/";
const FIXTURE: &str = include_str!("fixtures/rdf-v1/anonymous.ttl");

fn import(file: &str, input: &[u8], flags: &[&str]) -> Output {
    let temp = tempfile::tempdir().unwrap();
    let output = import_with_tmp(file, input, flags, temp.path());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    output
}

fn import_with_tmp(file: &str, input: &[u8], flags: &[&str], temp: &std::path::Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tixology"))
        .args(["import", "turtle", "/spec/docs/", "source", file])
        .args(flags)
        .env_clear()
        .env("TMPDIR", temp)
        .env("TEMP", temp)
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let result = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        result.unwrap();
    }
    output
}

fn manifest(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn restart_reproduces_golden_manifest_from_file_and_stdin() {
    // Put the list head in part one and its properties in part two.
    let split = FIXTURE.find("_:shared v:list").unwrap();
    let input = format!(
        "{}{}{}",
        &FIXTURE[..split],
        "_:shared v:repeat <object> .\n".repeat(254),
        &FIXTURE[split..],
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("input.ttl");
    std::fs::write(&file, &input).unwrap();
    let flags = ["--preflight", "--base", BASE];
    let from_file = manifest(import(file.to_str().unwrap(), b"", &flags));
    let from_stdin = manifest(import("-", input.as_bytes(), &flags));
    assert_eq!(from_file, from_stdin);
    assert_eq!(
        from_file,
        serde_json::from_str::<Value>(include_str!("fixtures/rdf-v1/anonymous.json")).unwrap()
    );
}

#[test]
fn exact_fit_and_one_byte_over_have_stable_diagnostics() {
    let statement = |size| format!("<urn:s> <urn:p> \"{}\" .\n", "x".repeat(size - 21));
    let exact = statement(MAX_PART_BYTES);
    let result = manifest(import("-", exact.as_bytes(), &["--preflight"]));
    assert_eq!(
        result,
        serde_json::from_str::<Value>(include_str!("fixtures/rdf-v1/exact.json")).unwrap()
    );
    let too_big = format!("{exact}{}", statement(MAX_PART_BYTES + 1));
    for flags in [&["--preflight"][..], &[]] {
        let output = import("-", too_big.as_bytes(), flags);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("statement 2 exceeds 49152 encoded bytes"),
            "{stderr}"
        );
    }
}

#[test]
fn malformed_tail_is_reported_before_legacy_size_limit() {
    let text = "# padding\n".repeat(7_000) + "<urn:s> <urn:p> ] .\n";
    let output = import("-", text.as_bytes(), &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("line 7001"), "{stderr}");
}

#[test]
fn empty_input_has_no_parts() {
    let result = manifest(import("-", b"", &["--preflight"]));
    assert_eq!(
        result["manifest"],
        json!("54495852444631310000000000000000")
    );
}

#[test]
fn raw_only_changes_do_not_change_manifest_identity() {
    let first = manifest(import(
        "-",
        b"<urn:s> <urn:p> <urn:o> .\n",
        &["--preflight"],
    ));
    let second = manifest(import(
        "-",
        b"# comment\r\n<urn:s> <urn:p> <urn:o> .\r\n",
        &["--preflight"],
    ));
    assert_eq!(first["manifest"], second["manifest"]);
    assert_ne!(first["raw_sha256"], second["raw_sha256"]);
}

#[test]
fn spool_creation_failure_is_an_operational_error() {
    let temp = tempfile::tempdir().unwrap();
    let output = import_with_tmp(
        "-",
        b"<urn:s> <urn:p> <urn:o> .",
        &["--preflight"],
        &temp.path().join("missing"),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}
