use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const READER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn with_script(body: &str, test: impl FnOnce(Tix<'_>)) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("tix");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    test(Tix {
        executable: &path,
        directory: root.path(),
        origin: "http://127.0.0.1:8000",
        project: "test-project",
        profile: "test-reader",
        reader: READER,
        timeout: Duration::from_millis(250),
    });
}

#[test]
fn checks_exact_reader_and_pins_identity_again_on_the_request() {
    with_script(
        r#"
test "$1 $2 $3 $4 $5 $6 $7 $8" = '--origin http://127.0.0.1:8000 --project test-project --profile test-reader --identity-file -' || exit 1
pointer=$(cat)
test "$pointer" = '{"profile":"test-reader","public_key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}' || exit 1
test "$TIXOLOGY_RECOVERY_BUDGET_MS" = 0 || exit 1
shift 8
case "$1" in
  pubkey) printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' ;;
  request)
    test "$2" = GET && test "$3" = '/tasks/test/managed-events?generation=1&limit=64' || exit 1
    printf '{"events":[]}\n'
    ;;
  *) exit 1 ;;
esac
"#,
        |tix| {
            tix.check_reader().unwrap();
            assert_eq!(
                tix.get("/tasks/test/managed-events?generation=1&limit=64")
                    .unwrap(),
                b"{\"events\":[]}\n"
            );
        },
    );
}

#[test]
fn classifies_fixed_http_errors_and_rejects_changed_reader() {
    for (body, expected) in [
        ("tix: HTTP 400 Bad Request", Failure::InvalidPage),
        ("tix: HTTP 403 Forbidden", Failure::Unauthorized),
        ("tix: HTTP 404 Not Found", Failure::Scope),
        ("tix: HTTP 409 Conflict", Failure::Conflict),
        (
            "tix: request outcome unknown: HTTP 429 Too Many Requests",
            Failure::RateLimited,
        ),
        (
            "tix: selected identity does not match the pinned public key",
            Failure::Unauthorized,
        ),
        ("tix: HTTP 503 Service Unavailable", Failure::Unavailable),
    ] {
        with_script(&format!("printf '%s\\n' '{body}' >&2; exit 1"), |tix| {
            assert_eq!(tix.get("/"), Err(expected));
        });
    }
    with_script("printf '%064d\n' 0", |tix| {
        assert_eq!(tix.check_reader(), Err(Failure::Unauthorized));
    });
}

#[test]
fn bounds_child_lifetime_and_response_size() {
    with_script("sleep 10", |tix| {
        let started = std::time::Instant::now();
        assert_eq!(tix.get("/"), Err(Failure::Unavailable));
        assert!(started.elapsed() < Duration::from_secs(2));
    });
    with_script("cat /dev/zero", |tix| {
        assert_eq!(tix.get("/"), Err(Failure::InvalidPage));
    });
}
