use super::*;

fn config() -> Config {
    Config::parse(
        &json!({"origin":"https://example.test","project":"project","root":"phase",
           "reporter":"a".repeat(64),"observation_prefix":"/task/observations/","reader":"obs-reader"})
        .to_string(),
        "https://example.test",
        "project",
        "phase",
        "/task/phase/",
    )
    .unwrap()
}
fn observation() -> Value {
    json!({"id":"obs-reader","tree":"task","path":"/task/observations/obs-reader/"})
}
fn at_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn sample(now: u64) -> Value {
    json!({"version":1,"ticket":"task","observedAtMs":now,
    "nodes":[
        {"id":"task","kind":"ticket"},{"id":"assignment-1","kind":"assignment"},
        {"id":"session-1","kind":"session"},{"id":"command-1","kind":"command","observed":"held","holdReason":"uncertain_effect"},
        {"id":"artifact-1","kind":"artifact"},{"id":"reviewer-1","kind":"reviewer"},
        {"id":"host-1","kind":"host","capacity":{"used":1,"total":3}},
        {"id":"agent-1","kind":"agent"},{"id":"service-1","kind":"service"},{"id":"template-1","kind":"template"},
        {"id":"step-1","kind":"workflow_step"},{"id":"approval-1","kind":"approval"}
    ],"edges":[
        {"from":"task","to":"assignment-1","kind":"assigned"},{"from":"assignment-1","to":"session-1","kind":"session"},
        {"from":"session-1","to":"command-1","kind":"command"},{"from":"command-1","to":"artifact-1","kind":"artifact"},
        {"from":"artifact-1","to":"reviewer-1","kind":"review"},{"from":"host-1","to":"session-1","kind":"hosts"},
        {"from":"host-1","to":"agent-1","kind":"hosts"},{"from":"host-1","to":"service-1","kind":"hosts"},
        {"from":"agent-1","to":"template-1","kind":"uses_template"},{"from":"task","to":"step-1","kind":"workflow_step"},
        {"from":"step-1","to":"approval-1","kind":"approval"}
    ]})
}
fn row(owner: &str, seq: u64, at: u64, snapshot: &Value) -> Value {
    json!({"task_id":"obs-reader","owner":owner,"kind":"comment",
        "sequence":seq,"recorded_at":at/1000,"comment":snapshot.to_string()})
}
fn derive(conf: &mut Config, snapshot: &Value, author: &str, now: u64) -> Option<Value> {
    conf.read(
        &mut |request| match request.route.as_str() {
            "/nodes/obs-reader" => Ok(observation()),
            "/tasks/obs-reader/turns?after=0" => Ok(json!({
                "updates":[row(author,1,now,snapshot)],"cursor":1,"next_cursor":null
            })),
            path => panic!("unexpected {path}"),
        },
        "/task/phase/",
        "task",
    )
}

#[test]
fn projection_rejects_prose_unknown_edges_disconnected_and_future_and_redacts_stale() {
    let now = at_now();
    let original = sample(now);
    let author = "a".repeat(64);
    assert_eq!(
        derive(&mut config(), &original, &author, now).unwrap()["nodes"]
            .as_array()
            .unwrap()
            .len(),
        12
    );
    assert!(derive(&mut config(), &original, &"b".repeat(64), now).is_none());

    let mut malformed = original.clone();
    malformed["nodes"][3]["instruction"] = json!("credential-canary-not-rendered");
    assert!(derive(&mut config(), &malformed, &author, now).is_none());
    let oversized = config().read(
        &mut |request| match request.route.as_str() {
            "/nodes/obs-reader" => Ok(observation()),
            "/tasks/obs-reader/turns?after=0" => {
                let mut comment = row(&author, 1, now, &original);
                comment["comment"] = json!(format!("{original}{}", " ".repeat(MAX_COMMENT_BYTES)));
                Ok(json!({"updates":[comment],"cursor":1,"next_cursor":null}))
            }
            path => panic!("unexpected {path}"),
        },
        "/task/phase/",
        "task",
    );
    assert!(oversized.is_none());
    malformed = original.clone();
    malformed["nodes"][3]["holdReason"] = json!("arbitrary prose");
    assert!(derive(&mut config(), &malformed, &author, now).is_none());
    malformed = original.clone();
    malformed["edges"][0]["to"] = json!("host-1");
    assert!(derive(&mut config(), &malformed, &author, now).is_none());
    malformed = original.clone();
    malformed["edges"].as_array_mut().unwrap().pop();
    assert!(derive(&mut config(), &malformed, &author, now).is_none());
    assert!(derive(&mut config(), &sample(now + 5_000), &author, now).is_none());

    let when = now - MAX_AGE_MS;
    let stale = derive(&mut config(), &sample(when), &author, now).unwrap();
    assert_eq!(
        stale,
        json!({"scope":"reader","observedAtMs":when,"stale":true})
    );
}

#[test]
fn catchup_does_not_release_old_graph_and_refetches_latest_on_every_view() {
    let mut conf = config();
    let now = at_now();
    let snapshot = sample(now);
    let author = "a".repeat(64);
    for expected in [None, Some("reader"), None] {
        let graph = conf.read(&mut |request| {
            if request.route == "/nodes/obs-reader" {
                return Ok(observation());
            }
            let after = request.route.strip_prefix("/tasks/obs-reader/turns?after=").unwrap().parse::<u64>().unwrap();
            let cursor = (after + 20).min(82);
            let author = if expected.is_none() && after == 81 { "b".repeat(64) } else { author.clone() };
            let updates = ((after+1)..=cursor).map(|seq| row(&author,seq,now,&snapshot)).collect::<Vec<_>>();
            Ok(json!({"updates":updates,"cursor":cursor,"next_cursor":(cursor < 82).then_some(cursor)}))
        }, "/task/phase/", "task");
        assert_eq!(
            graph.as_ref().and_then(|value| value["scope"].as_str()),
            expected
        );
    }
}

#[test]
fn rejects_observation_mapping_without_separate_scope_prefix() {
    let mapping = json!({"origin":"https://example.test","project":"project","root":"phase",
        "reporter":"a".repeat(64),"reader":"obs-reader"});
    assert!(
        Config::parse(
            &mapping.to_string(),
            "https://example.test",
            "project",
            "phase",
            "/task/phase/"
        )
        .is_err()
    );
}

#[test]
fn refuses_overlapping_roots_and_observation_path_drift() {
    for prefix in [
        "/task/phase/",
        "/task/phase/private/",
        "/task/",
        "/task/observations",
        "/spec/observations/",
    ] {
        let mapping = json!({"origin":"https://example.test","project":"project","root":"phase",
            "reporter":"a".repeat(64),"observation_prefix":prefix,"reader":"obs-reader"});
        assert!(
            Config::parse(
                &mapping.to_string(),
                "https://example.test",
                "project",
                "phase",
                "/task/phase/"
            )
            .is_err()
        );
    }
    let no_probe = config().read(
        &mut |_| panic!("overlapping root must not trigger observation requests"),
        "/task/observations/child/",
        "task",
    );
    assert!(no_probe.is_none());
    let graph = config().read(
        &mut |request| {
            assert_eq!(request.route, "/nodes/obs-reader");
            Ok(json!({"id":"obs-reader","tree":"task","path":"/task/phase/obs-reader/"}))
        },
        "/task/phase/",
        "task",
    );
    assert!(graph.is_none());
}

#[test]
fn delegated_scope_only_probes_provisioned_observation_leaves() {
    let mut conf = config();
    conf.restrict_to_branches(&BTreeSet::from(["/task/phase/".into()]));
    assert!(
        conf.read(
            &mut |_| panic!("out-of-branch observation request"),
            "/task/phase/",
            "task"
        )
        .is_none()
    );

    let mut conf = config();
    conf.restrict_to_branches(&BTreeSet::from([
        "/task/phase/".into(),
        "/task/observations/obs-reader/".into(),
    ]));
    let now = at_now();
    assert!(derive(&mut conf, &sample(now), &"a".repeat(64), now).is_some());
}
