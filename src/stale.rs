use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Progress,
    Waiting,
    Stale,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Build,
    Review,
    Integration,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub enum Worker {
    Running {
        at: u64,
    },
    Exited {
        at: u64,
    },
    Waiting {
        at: u64,
        until: u64,
        reason: WaitReason,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    Test,
    Review,
    Backoff,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub id: String,
    pub stage: Stage,
    pub start: u64,
    pub expires: u64,
    pub worker: Option<Worker>,
    #[serde(default)]
    pub retired: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub stage: Option<Stage>,
    pub digest: String,
    pub at: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub idle: u64,
    pub worker: u64,
    pub wait: u64,
    pub retries: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            idle: 900,
            worker: 300,
            wait: 3600,
            retries: 3,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub now: u64,
    pub active: Vec<Assignment>,
    pub events: Vec<Evidence>,
}

pub const PROTOCOL: &str = "stale-v1";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub phase: String,
    #[serde(default)]
    pub thresholds: Thresholds,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub protocol: &'static str,
    pub source: &'static str,
    pub phase: Option<String>,
    pub at: u64,
    pub thresholds: Thresholds,
    pub assignments: Vec<Assessment>,
}

impl Report {
    pub fn new(snapshot: &Snapshot, thresholds: Thresholds, phase: Option<String>) -> Self {
        Self {
            protocol: PROTOCOL,
            source: if phase.is_some() { "server" } else { "replay" },
            phase,
            at: snapshot.now,
            thresholds,
            assignments: assess(snapshot, thresholds),
        }
    }
}

pub const MAX_ASSIGNMENTS: usize = 512;
pub const MAX_EVENTS: usize = 4096;
pub const MAX_SECONDS: u64 = 86_400;
pub const MAX_RETRIES: usize = 64;

impl Thresholds {
    pub fn valid(self) -> bool {
        [self.idle, self.worker, self.wait]
            .into_iter()
            .all(|seconds| (1..=MAX_SECONDS).contains(&seconds))
            && (1..=MAX_RETRIES).contains(&self.retries)
    }
}

#[derive(Debug, Serialize)]
pub struct Assessment {
    pub id: String,
    pub stage: Stage,
    pub start: u64,
    pub expires: u64,
    pub state: State,
    pub reason: &'static str,
    pub last_progress_at: Option<u64>,
    pub retries: usize,
    pub wait_until: Option<u64>,
    pub wait_reason: Option<WaitReason>,
}

// The scaler and stale detector consume these same verified ledger kinds.
pub fn scaling_progress(kind: &str) -> bool {
    matches!(kind, "diff" | "test" | "log" | "resolved" | "accepted")
}

pub fn retry(kind: &str) -> bool {
    matches!(kind, "review_retry" | "test_retry")
}

fn progress(kind: &str) -> bool {
    scaling_progress(kind) || matches!(kind, "commit" | "review")
}

impl Snapshot {
    pub fn valid(&self) -> bool {
        self.active.len() <= MAX_ASSIGNMENTS
            && self.events.len() <= MAX_EVENTS
            && self.active.iter().all(|a| {
                crate::validate_id(&a.id).is_ok() && a.start <= self.now && a.start < a.expires
            })
            && self.events.iter().all(|e| {
                crate::validate_id(&e.id).is_ok() && !e.digest.is_empty() && e.digest.len() <= 128
            })
    }
}

pub fn assess(snapshot: &Snapshot, thresholds: Thresholds) -> Vec<Assessment> {
    let now = snapshot.now;
    // Compare the original timestamp before applying the assignment boundary,
    // so replaying a digest across a new lease cannot manufacture progress.
    let mut observed = BTreeMap::<_, BTreeMap<_, u64>>::new();
    for event in &snapshot.events {
        if event.at <= now && (progress(&event.kind) || retry(&event.kind)) {
            observed
                .entry((event.id.as_str(), event.stage.unwrap_or(Stage::Build)))
                .or_default()
                .entry((event.kind.as_str(), event.digest.as_str()))
                .and_modify(|at| *at = (*at).min(event.at))
                .or_insert(event.at);
        }
    }
    let mut result = Vec::new();
    for assignment in snapshot.active.iter().filter(|a| !a.retired) {
        let events = observed
            .get(&(assignment.id.as_str(), assignment.stage))
            .into_iter()
            .flatten();
        let last_progress_at = events
            .clone()
            .filter(|((kind, _), at)| progress(kind) && **at >= assignment.start)
            .map(|(_, at)| *at)
            .max();
        let baseline = last_progress_at.unwrap_or(assignment.start);
        let retries = events
            .filter(|((kind, _), at)| {
                retry(kind)
                    && **at >= assignment.start
                    && last_progress_at.is_none_or(|last| **at > last)
                    && now - **at < thresholds.idle
            })
            .count();
        let present = |at| at >= assignment.start && at <= now;
        let fresh = |at| present(at) && now - at < thresholds.worker;
        let worker = assignment.worker;
        let wait = match worker {
            Some(Worker::Waiting { at, until, reason }) if present(at) && until > at => {
                Some((until.min(at.saturating_add(thresholds.wait)), reason))
            }
            _ => None,
        };
        let wait_until = wait.map(|(until, _)| until);
        let (state, reason) = if now >= assignment.expires {
            (State::Stale, "lease_expired")
        } else if matches!(worker, Some(Worker::Exited { at }) if fresh(at)) {
            (State::Stale, "worker_exited")
        } else if wait_until.is_some_and(|until| now < until) {
            (State::Waiting, "bounded_wait")
        } else if retries >= thresholds.retries {
            (State::Stale, "retries_without_progress")
        } else if last_progress_at.is_some_and(|last| now - last < thresholds.idle) {
            (State::Progress, "verified_progress")
        } else if matches!(worker, Some(Worker::Running { at }) if fresh(at))
            && now - baseline >= thresholds.idle
        {
            (State::Stale, "no_verified_progress")
        } else if matches!(worker, Some(Worker::Running { at }) if fresh(at)) {
            (State::Unknown, "within_idle_threshold")
        } else {
            (State::Unknown, "worker_visibility_unknown")
        };
        result.push(Assessment {
            id: assignment.id.clone(),
            stage: assignment.stage,
            start: assignment.start,
            expires: assignment.expires,
            state,
            reason,
            last_progress_at,
            retries,
            wait_until,
            wait_reason: wait.map(|(_, reason)| reason),
        });
    }
    result.sort_by(|a, b| (&a.id, a.stage, a.start).cmp(&(&b.id, b.stage, b.start)));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(kind: &str, digest: &str, at: u64) -> Evidence {
        Evidence {
            id: "task".into(),
            kind: kind.into(),
            stage: None,
            digest: digest.into(),
            at,
        }
    }

    fn snapshot(worker: Option<Worker>, events: Vec<Evidence>) -> Snapshot {
        Snapshot {
            now: 100,
            active: vec![Assignment {
                id: "task".into(),
                stage: Stage::Build,
                start: 1,
                expires: 120,
                worker,
                retired: false,
            }],
            events,
        }
    }

    fn state(snapshot: &Snapshot) -> State {
        assess(
            snapshot,
            Thresholds {
                idle: 30,
                worker: 20,
                wait: 60,
                retries: 3,
            },
        )[0]
        .state
    }

    #[test]
    fn fresh_exit_takes_precedence_over_recent_progress() {
        assert_eq!(
            state(&snapshot(
                Some(Worker::Exited { at: 99 }),
                vec![observation("diff", "v1", 98)]
            )),
            State::Stale
        );
    }

    #[test]
    fn quiet_test_is_a_bounded_wait() {
        let mut input = snapshot(
            Some(Worker::Waiting {
                at: 70,
                until: 120,
                reason: WaitReason::Test,
            }),
            vec![],
        );
        assert_eq!(state(&input), State::Waiting);
        input.now = 120;
        assert_eq!(state(&input), State::Stale);
    }

    #[test]
    fn a_wait_cannot_survive_its_cap_or_mask_expired_authority() {
        let mut input = snapshot(
            Some(Worker::Waiting {
                at: 1,
                until: 200,
                reason: WaitReason::Test,
            }),
            vec![],
        );
        assert_eq!(state(&input), State::Unknown);
        input.active[0].worker = Some(Worker::Waiting {
            at: 95,
            until: 140,
            reason: WaitReason::Review,
        });
        assert_eq!(state(&input), State::Waiting);
        input.now = 120;
        assert_eq!(state(&input), State::Stale);
    }

    #[test]
    fn prior_lease_digests_do_not_refresh_a_reclaimed_assignment() {
        let mut input = snapshot(
            Some(Worker::Running { at: 99 }),
            vec![
                observation("diff", "same", 15),
                observation("diff", "same", 95),
            ],
        );
        input.active[0].start = 50;
        assert_eq!(state(&input), State::Stale);
        input.events.push(observation("commit", "new-head", 98));
        assert_eq!(state(&input), State::Progress);
    }

    #[test]
    fn stale_worker_visibility_and_old_or_duplicate_evidence_do_not_count() {
        let events = vec![
            observation("diff", "v1", 15),
            observation("diff", "v1", 95),
            observation("heartbeat", "ping", 99),
            observation("test", "future", 101),
        ];
        let mut input = snapshot(Some(Worker::Running { at: 79 }), events);
        assert_eq!(state(&input), State::Unknown);
        input.active[0].worker = Some(Worker::Running { at: 99 });
        assert_eq!(state(&input), State::Stale);
    }

    #[test]
    fn retries_use_unique_attempts_since_last_progress() {
        let mut input = snapshot(
            None,
            vec![
                observation("review_retry", "a", 96),
                observation("test_retry", "b", 97),
                observation("test_retry", "b", 98),
            ],
        );
        assert_eq!(state(&input), State::Unknown);
        input.events.push(observation("test_retry", "c", 98));
        assert_eq!(state(&input), State::Stale);
        input.events.push(observation("test", "success", 99));
        assert_eq!(state(&input), State::Progress);
    }
}

#[test]
fn live_stale_query_is_an_exact_read() {
    assert!(crate::is_read_only("POST", "/workflow/stale"));
    assert!(!crate::is_read_only("POST", "/workflow/stale?other=1"));
}
