use super::*;

fn body(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

fn reply_error(status: http::StatusCode) -> ReplyError {
    ReplyError {
        status: Some(status),
        diagnostic: failure(format!("HTTP {status}")),
    }
}

fn node(id: &str, path: &str) -> Value {
    json!({"id": id, "path": path, "tree": "task"})
}

fn listing(items: Vec<Value>, total: usize, next: Option<&str>) -> Vec<u8> {
    body(json!({"items":items, "total":total, "next_cursor":next}))
}

#[test]
fn read_prefers_exact_id_and_leaves_denial_intact() {
    let exact = body(node("work", "/task/direct/"));
    let read = read_node("work", &mut |request| {
        assert_eq!(request.route, "/nodes/work");
        Ok(exact.clone())
    })
    .unwrap();
    assert_eq!(read, exact);
    let error = read_node("work", &mut |request| {
        assert_eq!(request.route, "/nodes/work");
        Err(reply_error(http::StatusCode::FORBIDDEN))
    })
    .unwrap_err();
    assert_eq!(error.1.to_string(), "HTTP 403 Forbidden");
}

#[test]
fn read_resolves_path_and_leaf_through_all_status_pages() {
    for input in ["leaf", "/task/b/leaf/"] {
        let exact_path = input.starts_with("/");
        let mut count = 0;
        let read = read_node(input, &mut |request| {
            count += 1;
            match request.route.as_str() {
                "/nodes/leaf" if !exact_path => Err(reply_error(http::StatusCode::NOT_FOUND)),
                "/tasks/list" => {
                    let requested: Value =
                        serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                    assert_eq!(requested["completion"], "all");
                    assert_eq!(requested["limit"], LIST_LIMIT);
                    match (exact_path, requested["cursor"].as_str()) {
                        (true, None) => {
                            assert_eq!(requested["path"], input);
                            Ok(listing(
                                vec![
                                    node("generated", input),
                                    node("child", "/task/b/leaf/child/"),
                                ],
                                2,
                                None,
                            ))
                        }
                        (false, None) => {
                            assert!(requested["path"].is_null());
                            Ok(listing(
                                vec![node("unrelated", "/task/a/other/")],
                                2,
                                Some("next"),
                            ))
                        }
                        (false, Some("next")) => {
                            Ok(listing(vec![node("generated", "/task/b/leaf/")], 2, None))
                        }
                        _ => panic!("unexpected list request"),
                    }
                }
                "/nodes/generated" => Ok(body(node("generated", "/task/b/leaf/"))),
                _ => panic!("unexpected {}", request.route),
            }
        })
        .unwrap();
        assert_eq!(
            json_reply(&read).unwrap(),
            node("generated", "/task/b/leaf/")
        );
        assert_eq!(count, if exact_path { 2 } else { 4 });
    }
}

#[test]
fn read_refuses_ambiguity_incomplete_scan_and_a_moved_match() {
    for (tail, message) in [
        (
            listing(vec![node("second", "/task/b/leaf/")], 2, None),
            "ambiguous",
        ),
        (listing(vec![], 2, None), "incomplete"),
        (
            listing(vec![node("other", "/task/b/other/")], 2, None),
            "changed during lookup",
        ),
    ] {
        let err = read_node("leaf", &mut |request| match request.route.as_str() {
            "/nodes/leaf" => Err(reply_error(http::StatusCode::NOT_FOUND)),
            "/tasks/list" => {
                let requested: Value =
                    serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                Ok(if requested["cursor"].is_null() {
                    listing(vec![node("first", "/task/a/leaf/")], 2, Some("next"))
                } else {
                    tail.clone()
                })
            }
            "/nodes/first" if message == "changed during lookup" => {
                Ok(body(node("first", "/task/a/moved/")))
            }
            _ => panic!("unexpected {}", request.route),
        })
        .unwrap_err();
        assert!(err.1.to_string().contains(message));
        assert!(!err.1.to_string().contains("second"));
        assert!(!err.1.to_string().contains("/task/"));
    }
}

#[test]
fn phase_guidance_requires_a_readable_task_node_after_404() {
    let mut requests = Vec::new();
    let err = phase_status("group", &mut |request| {
        requests.push(request.route.clone());
        match request.route.as_str() {
            "/phases/group/status" => Err(reply_error(http::StatusCode::NOT_FOUND)),
            "/nodes/group" => Ok(body(node("group", "/task/group/"))),
            _ => panic!("unexpected {}", request.route),
        }
    })
    .unwrap_err();
    assert_eq!(requests, ["/phases/group/status", "/nodes/group"]);
    let diagnostic = err.1.to_string();
    assert!(diagnostic.contains("404"));
    assert!(diagnostic.contains("tix read group"));
    assert!(diagnostic.contains("tix graph dependencies --task group"));

    let err = phase_status("group", &mut |request| {
        assert_eq!(request.route, "/phases/group/status");
        Err(reply_error(http::StatusCode::FORBIDDEN))
    })
    .unwrap_err();
    assert_eq!(err.1.to_string(), "HTTP 403 Forbidden");

    let err = phase_status("group", &mut |_| {
        Err(reply_error(http::StatusCode::NOT_FOUND))
    })
    .unwrap_err();
    assert_eq!(err.1.to_string(), "HTTP 404 Not Found");
}

fn comments(after: u64, latest: Option<u32>) -> Comments {
    Comments {
        id: "ticket".into(),
        after,
        latest,
        all: latest.is_none(),
    }
}

fn history_page(
    sequences: impl IntoIterator<Item = u64>,
    cursor: u64,
    next: Option<u64>,
) -> Vec<u8> {
    let updates: Vec<_> = sequences
        .into_iter()
        .map(|sequence| json!({"sequence":sequence, "task_id":"ticket", "kind":"turn_update", "comment":"raw text"}))
        .collect();
    body(json!({"updates":updates, "cursor":cursor, "next_cursor":next}))
}

#[test]
fn comments_all_and_latest_walk_pages_in_order_and_keep_the_resume_cursor() {
    for limit in [None, Some(2), Some(1)] {
        let pages = |request: Request| match request.route.as_str() {
            "/tasks/ticket/turns?after=40" => Ok(history_page([41, 45], 45, Some(45))),
            "/tasks/ticket/turns?after=45" => Ok(history_page([51], 51, None)),
            _ => panic!("unexpected {}", request.route),
        };
        let output = comment_history(&comments(40, limit), &mut { pages }).unwrap();
        let actual: Vec<_> = output["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["sequence"].as_u64().unwrap())
            .collect();
        let expected = &([41, 45, 51])[3 - limit.unwrap_or(3) as usize..];
        assert_eq!(actual, expected);
        assert_eq!(output["cursor"], 51);
        assert!(output["next_cursor"].is_null());
    }
}

#[test]
fn comments_reject_invalid_cursor_and_incomplete_history_even_for_latest() {
    let args = comments(10, Some(1));
    let invalid =
        comment_history(&args, &mut |_| Ok(history_page([10], 10, Some(10)))).unwrap_err();
    assert!(invalid.1.to_string().contains("invalid comment history"));
    let invalid =
        comment_history(&args, &mut |_| Ok(history_page([11], 11, Some(10)))).unwrap_err();
    assert!(invalid.1.to_string().contains("invalid comment history"));

    let mut cursor = args.after;
    let error = comment_history(&args, &mut |_| {
        cursor += 1;
        Ok(history_page([cursor], cursor, Some(cursor)))
    })
    .unwrap_err();
    assert!(error.1.to_string().contains("exceeds the scan bound"));
    assert_eq!(cursor - args.after, COMMENT_PAGES as u64);
}
