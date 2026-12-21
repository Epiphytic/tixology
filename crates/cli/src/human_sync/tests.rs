use super::*;

#[test]
fn paging_disconnect_resume_and_tombstone() {
    let binding = binding(1);
    let mut cache = Cache::new(binding.clone());
    let first = Page::Snapshot {
        epoch: 1,
        head: 2,
        offset: 0,
        rows: vec![ticket(0)],
        more: true,
    };
    cache.apply(&binding, first.clone()).unwrap();
    assert_eq!(cache.freshness(), Freshness::Unknown);
    assert_eq!(
        cache.position(),
        Position::Snapshot {
            epoch: 1,
            head: 2,
            offset: 1
        }
    );
    cache.apply(&binding, first).unwrap();
    cache.disconnected();
    cache
        .apply(
            &binding,
            Page::Snapshot {
                epoch: 1,
                head: 2,
                offset: 1,
                rows: vec![ticket(1)],
                more: false,
            },
        )
        .unwrap();
    assert_eq!(cache.freshness(), Freshness::Current);
    assert_eq!(cache.dependencies("ticket-1").count(), 1);
    cache
        .apply(
            &binding,
            Page::Changes {
                epoch: 1,
                after: 2,
                head: 3,
                changes: vec![Change::Delete {
                    sequence: 3,
                    id: "ticket-0".into(),
                }],
            },
        )
        .unwrap();
    assert!(cache.get("ticket-0").is_none());
    assert!(cache.get("ticket-1").is_some());
    assert_eq!(cache.dependencies("ticket-1").count(), 0);
}

fn binding(index: u8) -> Binding {
    Binding::new(
        &format!("http://127.0.0.1:{}", 9000 + u16::from(index)),
        "fixture",
        "/task/team/",
        &"a".repeat(64),
        "reader",
    )
    .unwrap()
}

fn ticket(index: usize) -> Ticket {
    Ticket {
        id: format!("ticket-{index}"),
        path: format!("/task/team/ticket-{index}/"),
        version: 1,
        title: "Fixture title".into(),
        dependencies: index
            .checked_sub(1)
            .map(|previous| format!("ticket-{previous}"))
            .into_iter()
            .collect(),
    }
}

struct FixtureFeed(Option<Result<Page, FetchError>>);

impl Feed for FixtureFeed {
    fn fetch(&mut self, scope: &Binding, _: Position) -> Result<FetchedPage, FetchError> {
        self.0
            .take()
            .expect("one fixture response")
            .map(|page| FetchedPage {
                binding: scope.clone(),
                page,
            })
    }
}

#[test]
fn changed_revision_gap_and_revocation_fail_closed() {
    let binding = binding(1);
    let mut cache = Cache::new(binding.clone());
    cache
        .apply(
            &binding,
            Page::Snapshot {
                epoch: 7,
                head: 2,
                offset: 0,
                rows: vec![ticket(0)],
                more: true,
            },
        )
        .unwrap();
    assert_eq!(
        cache.apply(
            &binding,
            Page::Snapshot {
                epoch: 7,
                head: 3,
                offset: 1,
                rows: vec![ticket(1)],
                more: false,
            }
        ),
        Err(Error::Gap)
    );
    assert_eq!(
        cache.position(),
        Position::Snapshot {
            epoch: 7,
            head: 2,
            offset: 1
        }
    );
    let _ = cache.refresh_page(&mut FixtureFeed(Some(Err(FetchError::Gap))));
    assert_eq!(cache.position(), Position::Empty);
    cache
        .apply(
            &binding,
            Page::Snapshot {
                epoch: 8,
                head: 4,
                offset: 0,
                rows: vec![ticket(0)],
                more: false,
            },
        )
        .unwrap();
    let mut newer = ticket(0);
    newer.version = 2;
    let gap = Page::Changes {
        epoch: 8,
        after: 4,
        head: 7,
        changes: vec![
            Change::Upsert {
                sequence: 5,
                row: newer.clone(),
            },
            Change::Delete {
                sequence: 7,
                id: "ticket-0".into(),
            },
        ],
    };
    assert_eq!(cache.apply(&binding, gap), Err(Error::Gap));
    assert!(cache.get("ticket-0").is_none());
    assert_eq!(cache.position(), Position::Changes { epoch: 8, after: 4 });
    let valid = Page::Changes {
        epoch: 8,
        after: 4,
        head: 5,
        changes: vec![Change::Upsert {
            sequence: 5,
            row: newer,
        }],
    };
    cache.apply(&binding, valid.clone()).unwrap();
    assert_eq!(cache.get("ticket-0").unwrap().version, 2);
    cache.apply(&binding, valid).unwrap();
    assert_eq!(cache.freshness(), Freshness::Unknown);
    let _ = cache.refresh_page(&mut FixtureFeed(Some(Err(FetchError::Unavailable))));
    assert_eq!(cache.freshness(), Freshness::Unknown);
    let _ = cache.refresh_page(&mut FixtureFeed(Some(Err(FetchError::Revoked))));
    assert_eq!(cache.freshness(), Freshness::Revoked);
    assert!(cache.data.rows.is_empty());
    cache.reset();
    assert_eq!(cache.freshness(), Freshness::Revoked);
}

#[cfg(unix)]
#[test]
fn checkpoint_resumes_and_requires_fresh_authority() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("state");
    let mut cache = Cache::new(binding(1));
    let pinned = binding(1);
    cache
        .apply(
            &pinned,
            Page::Snapshot {
                epoch: 2,
                head: 0,
                offset: 0,
                rows: vec![ticket(0)],
                more: true,
            },
        )
        .unwrap();
    cache.checkpoint(&path).unwrap();
    assert!(matches!(
        Cache::reopen(binding(2), &path),
        Err(Error::Scope)
    ));
    let mut cache = Cache::reopen(pinned.clone(), &path).unwrap();
    assert_eq!(
        cache.position(),
        Position::Snapshot {
            epoch: 2,
            head: 0,
            offset: 1
        }
    );
    assert!(cache.get("ticket-0").is_none());
    cache
        .apply(
            &pinned,
            Page::Snapshot {
                epoch: 2,
                head: 0,
                offset: 1,
                rows: vec![ticket(1)],
                more: false,
            },
        )
        .unwrap();
    let revalidate = Page::Changes {
        epoch: 2,
        after: 0,
        head: 0,
        changes: vec![],
    };
    cache.apply(&pinned, revalidate.clone()).unwrap();
    cache.checkpoint(&path).unwrap();
    let mut cache = Cache::reopen(pinned.clone(), &path).unwrap();
    assert!(cache.get("ticket-0").is_none());
    cache.apply(&pinned, revalidate).unwrap();
    assert_eq!(cache.get("ticket-0").unwrap().id, "ticket-0");
    let lost_save = cache.refresh_page(&mut FixtureFeed(Some(Err(FetchError::Revoked))));
    assert_eq!(lost_save, Err(FetchError::Revoked));
    let old_checkpoint = Cache::reopen(pinned.clone(), &path).unwrap();
    assert_eq!(old_checkpoint.freshness(), Freshness::Unknown);
    assert!(old_checkpoint.get("ticket-0").is_none());

    assert_eq!(
        cache.refresh_checkpointed(&mut FixtureFeed(Some(Err(FetchError::Revoked))), &path),
        Err(FetchError::Revoked)
    );
    assert_eq!(
        Cache::reopen(pinned, &path).unwrap().freshness(),
        Freshness::Revoked
    );
}

#[test]
fn uncertain_replay_reconciles_exact_operation_and_rechecks_authority() {
    struct Origin {
        lookups: Vec<Lookup>,
        allowed: bool,
        sent: usize,
        operation: Option<[u8; 32]>,
    }
    impl ReplayTransport for Origin {
        fn lookup(&mut self, _: &Binding, edit: &Edit) -> Lookup {
            if let Some(operation) = self.operation {
                assert_eq!(operation, edit.operation_id());
            }
            self.lookups.remove(0)
        }
        fn authorize_write(&mut self, _: &Binding, _: &Edit) -> bool {
            self.allowed
        }
        fn submit(&mut self, _: &Binding, edit: &Edit) -> Replay {
            self.operation = Some(edit.operation_id());
            self.sent += 1;
            Replay::Unknown
        }
    }
    let scope = binding(1);
    let edit = Edit::new(&scope, "ticket-0", "/task/team/ticket-0/", 1, "Edited").unwrap();
    let mut origin = Origin {
        lookups: vec![Lookup::Absent, Lookup::Unknown],
        allowed: true,
        sent: 0,
        operation: None,
    };
    assert_eq!(replay(&binding(2), &edit, &mut origin), Err(Error::Scope));
    assert_eq!(replay(&scope, &edit, &mut origin), Ok(Replay::Unknown));
    origin.lookups = vec![Lookup::Committed];
    origin.allowed = false;
    assert_eq!(replay(&scope, &edit, &mut origin), Ok(Replay::Blocked));
    assert_eq!(origin.lookups, vec![Lookup::Committed]);
    origin.allowed = true;
    assert_eq!(replay(&scope, &edit, &mut origin), Ok(Replay::Committed));
    assert_eq!(origin.sent, 1);
}

#[cfg(unix)]
#[test]
#[ignore = "profiles three independent fixture origins"]
fn profile_fixture_30k_tickets() {
    use std::{os::unix::fs::PermissionsExt, time::Instant};
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().canonicalize().unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    const TICKETS: usize = 10_000;
    const INCREMENT: usize = 100;
    for host in 1..=3u8 {
        let binding = binding(host);
        let mut cache = Cache::new(binding.clone());
        let path = directory.join(format!("host-{host}.json"));
        let started = Instant::now();
        let mut initial_bytes = 0;
        let mut initial_pages = 0;
        for offset in (0..TICKETS).step_by(PAGE_LIMIT) {
            let end = (offset + PAGE_LIMIT).min(TICKETS);
            let page = Page::Snapshot {
                epoch: 1,
                head: 0,
                offset,
                rows: (offset..end).map(ticket).collect(),
                more: end < TICKETS,
            };
            let body = serde_json::to_vec(&page).unwrap();
            initial_bytes += body.len() + serde_json::to_vec(&cache.position()).unwrap().len();
            initial_pages += 1;
            let decoded = Page::decode(&body).unwrap();
            cache
                .refresh_page(&mut FixtureFeed(Some(Ok(decoded))))
                .unwrap();
        }
        cache.checkpoint(&path).unwrap();
        let initial_elapsed = started.elapsed();
        let initial_disk = std::fs::metadata(&path).unwrap().len();
        let started = Instant::now();
        let mut cache = Cache::reopen(binding.clone(), &path).unwrap();
        let changes = (0..INCREMENT)
            .map(|i| {
                let mut row = ticket(i);
                row.version = 2;
                row.title.push_str(" updated");
                Change::Upsert {
                    sequence: (i + 1) as u64,
                    row,
                }
            })
            .collect();
        let page = Page::Changes {
            epoch: 1,
            after: 0,
            head: INCREMENT as u64,
            changes,
        };
        let body = serde_json::to_vec(&page).unwrap();
        let incremental_bytes = body.len() + serde_json::to_vec(&cache.position()).unwrap().len();
        cache
            .refresh_page(&mut FixtureFeed(Some(Ok(Page::decode(&body).unwrap()))))
            .unwrap();
        cache.checkpoint(&path).unwrap();
        let incremental_elapsed = started.elapsed();
        assert_eq!(cache.data.rows.len(), TICKETS);
        assert_eq!(cache.get("ticket-0").unwrap().version, 2);
        println!(
            "origin={host} tickets={TICKETS} initial_pages={initial_pages} initial_ms={} initial_wire_bytes={initial_bytes} initial_disk_bytes={initial_disk} changes={INCREMENT} incremental_ms={} incremental_wire_bytes={incremental_bytes} incremental_disk_bytes={}",
            initial_elapsed.as_millis(),
            incremental_elapsed.as_millis(),
            std::fs::metadata(&path).unwrap().len()
        );
    }
}

#[test]
fn an_incremental_page_cannot_lower_an_already_observed_head() {
    let scope = binding(1);
    let mut cache = Cache::new(scope.clone());
    cache
        .apply(
            &scope,
            Page::Snapshot {
                epoch: 1,
                head: 0,
                offset: 0,
                rows: vec![ticket(0)],
                more: false,
            },
        )
        .unwrap();
    let mut next = ticket(0);
    next.version = 2;
    cache
        .apply(
            &scope,
            Page::Changes {
                epoch: 1,
                after: 0,
                head: 2,
                changes: vec![Change::Upsert {
                    sequence: 1,
                    row: next,
                }],
            },
        )
        .unwrap();
    assert_eq!(cache.freshness(), Freshness::Unknown);
    assert_eq!(
        cache.refresh_page(&mut FixtureFeed(Some(Ok(Page::Changes {
            epoch: 1,
            after: 1,
            head: 1,
            changes: vec![],
        })))),
        Err(FetchError::Gap)
    );
    assert_eq!(cache.position(), Position::Empty);
    assert!(cache.get("ticket-0").is_none());
}

#[test]
fn feed_cannot_cross_bindings_with_identical_ticket_ids() {
    struct Misbound;
    impl Feed for Misbound {
        fn fetch(&mut self, _: &Binding, _: Position) -> Result<FetchedPage, FetchError> {
            Ok(FetchedPage {
                binding: binding(2),
                page: Page::Snapshot {
                    epoch: 1,
                    head: 0,
                    offset: 0,
                    rows: vec![ticket(0)],
                    more: false,
                },
            })
        }
    }
    let mut cache = Cache::new(binding(1));
    assert_eq!(
        cache.refresh_page(&mut Misbound),
        Err(FetchError::InvalidPage(Error::Scope))
    );
    assert_eq!(cache.position(), Position::Empty);
    assert!(cache.get("ticket-0").is_none());
}

#[test]
fn reset_retains_snapshot_epoch_and_watermark_floor() {
    let scope = binding(1);
    let mut cache = Cache::new(scope.clone());
    cache
        .apply(
            &scope,
            Page::Snapshot {
                epoch: 2,
                head: 10,
                offset: 0,
                rows: vec![ticket(0)],
                more: false,
            },
        )
        .unwrap();
    cache.reset();
    for (epoch, head) in [(1, 100), (2, 9)] {
        assert_eq!(
            cache.apply(
                &scope,
                Page::Snapshot {
                    epoch,
                    head,
                    offset: 0,
                    rows: vec![ticket(0)],
                    more: false
                }
            ),
            Err(Error::Gap)
        );
    }
    assert_eq!(cache.position(), Position::Empty);
}
