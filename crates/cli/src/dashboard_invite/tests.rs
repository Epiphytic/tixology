use std::io::Read;

use super::*;

const ORIGIN: &str = "https://invitation.example";
const PROJECT: &str = "sample";
const SCOPE: &str = "/task/example/";
const ID: &str = "0123456789abcdef0123456789abcdef";
const OLD_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn issued() -> Value {
    json!({
        "version": 1, "invitation_id": ID, "secret": SECRET, "scope": SCOPE,
        "expires_at": (time::OffsetDateTime::now_utc() + time::Duration::minutes(10)).unix_timestamp(),
        "grant_seconds": 86400
    })
}

fn issue() -> Issue {
    Issue {
        scope: SCOPE.to_owned(),
        delivery: Delivery::Chat,
    }
}

fn sink() -> (Option<Sink>, UnixStream) {
    let (socket, peer) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    (Some(Sink::Chat(socket)), peer)
}

fn bytes(value: &Value) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(serde_json::to_vec(value).unwrap())
}

#[test]
fn sends_one_private_message_and_a_separate_non_secret_receipt() {
    let (delivery, mut peer) = sink();
    let command = Command::Issue(issue());
    let mut receipt = None;
    command
        .execute(
            ORIGIN,
            PROJECT,
            |action, body| {
                assert_eq!(action, "issue");
                assert_eq!(body, json!({"scope": SCOPE}));
                Ok(bytes(&issued()))
            },
            |value| {
                assert!(receipt.replace(value).is_none());
                Ok(())
            },
            delivery,
        )
        .unwrap();
    let receipt = receipt.unwrap();
    assert_eq!(receipt["invitation_id"], ID);
    assert_eq!(receipt["scope"], SCOPE);
    assert!(!receipt.to_string().contains(SECRET));

    let mut message = String::new();
    peer.read_to_string(&mut message).unwrap();
    assert_eq!(message.matches(SECRET).count(), 1);
    for text in [
        SCOPE,
        "Read access",
        "single-use",
        "expires at",
        "fingerprint",
        "separate trusted channel",
        "approve",
        "replacement",
    ] {
        assert!(message.contains(text), "missing message text {text}");
    }
    let link = message
        .split_once("](")
        .unwrap()
        .1
        .split_once(')')
        .unwrap()
        .0;
    let url = url::Url::parse(link).unwrap();
    assert_eq!(url.origin().ascii_serialization(), ORIGIN);
    assert_eq!(url.path(), "/dashboard/");
    assert!(url.query().is_none());
    let fragment: std::collections::BTreeMap<_, _> =
        url::form_urlencoded::parse(url.fragment().unwrap().as_bytes()).collect();
    assert_eq!(fragment.len(), 4);
    assert_eq!(fragment["origin"], ORIGIN);
    assert_eq!(fragment["project"], PROJECT);
    assert_eq!(fragment["invitation_id"], ID);
    assert_eq!(fragment["secret"], SECRET);
}

#[test]
fn refuses_to_deliver_unverified_responses() {
    for (field, value) in [
        ("version", json!(2)),
        ("scope", json!("/task/other/")),
        ("origin", json!("https://other.example")),
        ("project", json!("other")),
        ("project", Value::Null),
        ("invitation_id", json!(SECRET)),
        ("secret", json!("invalid")),
        ("expires_at", json!(0)),
    ] {
        let (delivery, mut peer) = sink();
        let mut response = issued();
        response[field] = value;
        let error = Command::Issue(issue())
            .execute(
                ORIGIN,
                PROJECT,
                |_, _| Ok(bytes(&response)),
                |_| panic!("unverified response produced a receipt"),
                delivery,
            )
            .unwrap_err();
        assert_eq!(error.1.to_string(), UNVERIFIED);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
fn reissue_with_disconnected_delivery_sends_no_requests() {
    let command = Command::Reissue {
        invitation_id: OLD_ID.to_owned(),
        issue: issue(),
    };
    let (delivery, peer) = sink();
    delivery.as_ref().unwrap().check().unwrap();
    drop(peer);

    let error = command
        .execute(
            ORIGIN,
            PROJECT,
            |action, _| panic!("unexpected {action} request"),
            |_| panic!("disconnected delivery produced a receipt"),
            delivery,
        )
        .unwrap_err();
    assert_eq!(error.1.to_string(), "private chat socket is unavailable");
}

#[test]
fn reissue_with_delivery_disconnected_during_cancel_sends_no_issue_request() {
    let command = Command::Reissue {
        invitation_id: OLD_ID.to_owned(),
        issue: issue(),
    };
    let (delivery, peer) = sink();
    let mut peer = Some(peer);
    let mut actions = Vec::new();

    let error = command
        .execute(
            ORIGIN,
            PROJECT,
            |action, body| {
                actions.push(action.to_owned());
                assert_eq!(action, "cancel");
                assert_eq!(body, json!({"invitation_id": OLD_ID}));
                drop(peer.take().unwrap());
                Ok(bytes(
                    &json!({"version": 1, "invitation_id": OLD_ID, "cancelled": true}),
                ))
            },
            |_| panic!("disconnected delivery produced a receipt"),
            delivery,
        )
        .unwrap_err();
    assert_eq!(actions, ["cancel"]);
    assert_eq!(error.1.to_string(), "private chat socket is unavailable");
}

#[test]
fn reissue_waits_for_matching_cancellation() {
    let command = Command::Reissue {
        invitation_id: OLD_ID.to_owned(),
        issue: issue(),
    };
    for (cancelled, id, succeeds) in [
        (false, OLD_ID, false),
        (true, ID, false),
        (true, OLD_ID, true),
    ] {
        let (delivery, mut peer) = sink();
        let mut actions = Vec::new();
        let result = command.execute(
            ORIGIN,
            PROJECT,
            |action, body| {
                actions.push(action.to_owned());
                Ok(if action == "cancel" {
                    assert_eq!(body, json!({"invitation_id": OLD_ID}));
                    bytes(&json!({"version": 1, "invitation_id": id, "cancelled": cancelled}))
                } else {
                    assert_eq!(body, json!({"scope": SCOPE}));
                    bytes(&issued())
                })
            },
            |value| {
                assert!(succeeds);
                assert_eq!(value["invitation_id"], ID);
                Ok(())
            },
            delivery,
        );
        assert_eq!(result.is_ok(), succeeds);
        let mut message = String::new();
        peer.read_to_string(&mut message).unwrap();
        if succeeds {
            assert_eq!(actions, ["cancel", "issue"]);
            assert!(message.contains(ID));
        } else {
            assert_eq!(actions, ["cancel"]);
            assert!(message.is_empty());
        }
    }
}

#[test]
fn cancel_only_returns_an_id_receipt() {
    let command = Command::Cancel {
        invitation_id: ID.to_owned(),
    };
    command
        .execute(
            ORIGIN,
            PROJECT,
            |action, body| {
                assert_eq!(action, "cancel");
                assert_eq!(body, json!({"invitation_id": ID}));
                Ok(bytes(
                    &json!({"version": 1, "invitation_id": ID, "cancelled": true, "extra": SECRET}),
                ))
            },
            |value| {
                assert_eq!(value, json!({"invitation_id": ID, "cancelled": true}));
                Ok(())
            },
            None,
        )
        .unwrap();
}
