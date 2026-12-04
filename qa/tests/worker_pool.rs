mod common;

use common::{Project, key, pubkey};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::Read,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Waiting(Child);

impl Waiting {
    fn start(project: &Project, identity: u8, args: &[&str]) -> Self {
        let (origin, id) = project.0.split_once("/projects/").unwrap();
        Self(
            Command::new(std::env::var_os("TIXOLOGY_TEST_CLI").unwrap())
                .args(args)
                .env("TIXOLOGY_ORIGIN", origin)
                .env("TIXOLOGY_PROJECT", id)
                .env("TIXOLOGY_SECRET_KEY", key(identity))
                .env_remove("TIXOLOGY_PROFILE")
                .env_remove("TIXOLOGY_IDENTITY_FILE")
                .env_remove("TIXOLOGY_ACCESS_TOKEN")
                .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    fn finished(&mut self) -> bool {
        if let Some(status) = self.0.try_wait().unwrap() {
            assert!(status.success(), "waiting CLI exited with {status}");
            true
        } else {
            false
        }
    }

    fn take_result(&mut self) -> Value {
        until(|| self.finished());
        let mut data = String::new();
        self.0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut data)
            .unwrap();
        serde_json::from_str(&data).unwrap()
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for queue");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn waiting_reviewer_admits_follow_up_for_four_competing_workers() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"tree","path":"/task/tree/","title":"Project"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/tasks/tree/reassign",
        Some(json!({"assignee":pubkey(1)})),
        200,
    );
    for (key_id, actions) in [
        (2, vec!["read", "suggest"]),
        (3, vec!["read", "approve"]),
        (4, vec!["read", "claim"]),
        (5, vec!["read", "claim"]),
        (6, vec!["read", "claim"]),
        (7, vec!["read", "claim"]),
    ] {
        p.check(1,"POST","/grants",Some(json!({"id":format!("g{key_id}"),"parent_id":"root-task","recipient":pubkey(key_id),"branch":"/task/tree/","actions":actions,"delegable":false})),201);
    }
    let mut reviewer = Waiting::start(&p, 3, &["approvals", "list", "--wait"]);
    let mut workers: Vec<_> = (4..=7)
        .map(|i| Waiting::start(&p, i, &["next-task", "--wait"]))
        .collect();
    let proposal=p.check(2,"POST","/proposals",Some(json!({"kind":"follow_up","parent_id":"tree","expected_version":1,"id":"first","title":"First approved follow-up"})),201);
    let review = reviewer.take_result();
    assert_eq!(review["proposals"][0]["id"], proposal["id"]);
    assert!(workers.iter_mut().all(|w| !w.finished()));
    let approved = p.check(
        3,
        "POST",
        &format!("/proposals/{}/approve", proposal["id"].as_str().unwrap()),
        None,
        200,
    );
    assert_eq!(approved["reviewer"], pubkey(3));
    until(|| workers.iter_mut().any(Waiting::finished));
    assert_eq!(
        workers
            .iter_mut()
            .map(Waiting::finished)
            .filter(|done| *done)
            .count(),
        1
    );
    for id in ["second", "third", "fourth"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":format!("/task/tree/{id}/"),"title":id})),
            201,
        );
    }
    let actual = workers
        .iter_mut()
        .map(|w| w.take_result()["task"]["id"].as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        actual,
        BTreeSet::from(["first", "second", "third", "fourth"].map(str::to_owned))
    );
}

#[test]
fn a_fresh_cli_claim_fetches_all_readable_project_spec_pages() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"ticket","path":"/task/ticket/","title":"Start here"})),
        201,
    );
    for i in 0..24 {
        p.check(1,"POST","/nodes",Some(json!({"id":format!("spec{i}"),"path":format!("/spec/project/s{i}/"),"title":format!("Rule {i}")})),201);
    }
    let claim = Waiting::start(&p, 1, &["claim-next"]).take_result();
    assert_eq!(claim["task"]["id"], "ticket");
    assert_eq!(
        claim["context"]["specifications"].as_array().unwrap().len(),
        24
    );
    assert!(claim["context"]["next_cursor"].is_null());
}
