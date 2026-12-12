use super::*;

#[test]
fn refresh_refuses_same_worktree_lock() {
    let temp = fixture(&[("guide.md", "# G")]);
    let root = temp.path();
    let lock = fs::File::create(root.join(".git/tix-code-index-refresh.lock")).unwrap();
    lock.try_lock().unwrap();
    let error = check(root, Mode::Refresh).unwrap_err();
    assert!(
        error.contains("stale") && error.contains("in progress"),
        "{error}"
    );
    assert!(!root.join(OUTPUT).exists());
    drop(lock);
    check(root, Mode::Refresh).unwrap();
}

#[test]
fn input_edits_during_analysis_discard_new_or_noop_refresh() {
    let temp = rust_fixture();
    let root = temp.path();
    let empty_scip = r#"for dst in "$@"; do :; done; : > "$dst""#;
    let tool = fake_tool(root, ANALYZER, empty_scip);
    run(root, Mode::Refresh, &tool).unwrap();
    let before = existing(root).unwrap();
    let script = format!(
        "{empty_scip}; printf '# Changed' > '{}'",
        root.join("guide.md").display()
    );
    for text in ["# Before", "# Guide"] {
        fs::write(root.join("guide.md"), text).unwrap();
        let tool = fake_tool(root, ANALYZER, &script);
        let error = run(root, Mode::Refresh, &tool).unwrap_err();
        assert!(
            error.contains("stale") && error.contains("inputs changed"),
            "{error}"
        );
        assert_eq!(existing(root).unwrap(), before);
    }
}

#[test]
fn failed_refresh_keeps_old_graph_and_reports_stale() {
    let temp = fixture(&[("a.py", "def f(): pass\n")]);
    let root = temp.path();
    check(root, Mode::Refresh).unwrap();
    let before = existing(root).unwrap();
    fs::write(root.join("a.py"), "def incomplete(").unwrap();
    let error = check(root, Mode::Refresh).unwrap_err();
    assert!(error.contains("stale") && error.contains("a.py"), "{error}");
    assert_eq!(existing(root).unwrap(), before);
}

#[test]
fn exchange_preserves_raced_outputs_and_protects_initial_destination() {
    for replacing in [false, true] {
        let temp = fixture(&[("guide.md", "# G")]);
        let root = temp.path();
        let target = root.join(OUTPUT);
        let saved = root.join("docs/ontology/.tix-code-refresh/generation/index.ttl");
        if replacing {
            check(root, Mode::Refresh).unwrap();
            fs::write(root.join("guide.md"), "# New").unwrap();
        }
        let raced = format!("{STAMP}# raced\n");
        let error = atomic::refresh(root, Path::new("unused"), bounds::Limits::CODE, || {
            if replacing {
                fs::write(target.join("index.ttl"), &raced).unwrap();
            } else {
                fs::create_dir(&target).unwrap();
            }
        })
        .unwrap_err();
        assert!(error.contains(".tix-code-refresh"), "{error}");
        if replacing {
            assert_eq!(fs::read_to_string(saved).unwrap(), raced);
            assert!(check(root, Mode::Refresh).is_err());
            check(root, Mode::Check).unwrap();
        } else {
            assert!(fs::read_dir(&target).unwrap().next().is_none());
            fs::remove_dir(&target).unwrap();
            check(root, Mode::Refresh).unwrap();
            assert!(!saved.exists());
        }
    }
}
