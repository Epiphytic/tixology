use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAXIMUM_SLOTS: u64 = 64;
const DEFAULT_WINDOW: u64 = 300;
const DEFAULT_TTL: u64 = 300;

#[derive(Default)]
struct Scope<'a> {
    files: BTreeMap<&'a str, BTreeSet<&'a str>>,
    interfaces: BTreeSet<&'a str>,
    changes: BTreeSet<&'a str>,
}

impl<'a> Scope<'a> {
    fn parse(value: &'a Value) -> Option<Self> {
        let object = value.as_object()?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "files" | "regions" | "interfaces" | "changes"))
        {
            return None;
        }
        let names = |field: &str| match object.get(field) {
            None => Some(BTreeSet::new()),
            Some(values) => values
                .as_array()?
                .iter()
                .map(|value| value.as_str().filter(|name| !name.trim().is_empty()))
                .collect::<Option<BTreeSet<_>>>(),
        };

        let mut scope = Self {
            interfaces: names("interfaces")?,
            changes: names("changes")?,
            ..Self::default()
        };
        let whole_files = names("files")?;
        for &file in &whole_files {
            if !valid_path(file) {
                return None;
            }
            scope.files.entry(file).or_default();
        }
        for region in names("regions")? {
            let (file, name) = region.split_once('#')?;
            if !valid_path(file) || !valid_region(name) {
                return None;
            }
            if !whole_files.contains(file) {
                scope.files.entry(file).or_default().insert(name);
            }
        }
        if scope.files.is_empty() && scope.interfaces.is_empty() && scope.changes.is_empty() {
            return None;
        }
        Some(scope)
    }

    fn compatible(&self, other: &Self) -> bool {
        self.interfaces.is_disjoint(&other.interfaces)
            && self.changes.is_disjoint(&other.changes)
            && self.files.iter().all(|(path, regions)| {
                other.files.get(path).is_none_or(|other_regions| {
                    !regions.is_empty()
                        && !other_regions.is_empty()
                        && regions.is_disjoint(other_regions)
                })
            })
    }
}

fn valid_path(path: &str) -> bool {
    !path.contains(['\\', '#', '*', '\0'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn valid_region(name: &str) -> bool {
    !name.trim().is_empty() && !name.contains(['#', '*'])
}

pub(super) fn compatible(left: &Value, right: &Value) -> bool {
    Scope::parse(left)
        .zip(Scope::parse(right))
        .is_some_and(|(left, right)| left.compatible(&right))
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct State {
    since: u64,
    baseline: Option<u64>,
    weak_windows: u64,
    backoff_until: u64,
    backoffs: u32,
    seen: Vec<Evidence>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Evidence {
    id: String,
    kind: String,
    digest: String,
    at: u64,
    start: Option<u64>,
}

impl Evidence {
    fn progress(&self) -> bool {
        tixology::stale::scaling_progress(&self.kind)
    }

    fn interference(&self) -> bool {
        matches!(self.kind.as_str(), "overlap" | "invalidated" | "repair")
            || tixology::stale::retry(&self.kind)
    }

    fn key(&self) -> (&str, &str, &str) {
        (&self.id, &self.kind, &self.digest)
    }
}

type Assignments<'a> = BTreeMap<&'a str, (&'a Value, u64)>;

fn number(value: &Value, key: &str, default: u64) -> u64 {
    value[key].as_u64().unwrap_or(default)
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

fn id(value: &Value) -> Option<&str> {
    value["id"].as_str().filter(|id| !id.trim().is_empty())
}

fn record_evidence(
    state: &mut State,
    input: &Value,
    active: &Assignments<'_>,
    now: u64,
    retention: u64,
    window: u64,
) -> bool {
    let mut events = Vec::new();
    for event in list(input, "events") {
        let Some((id, kind, digest, at)) = id(event)
            .zip(event["kind"].as_str())
            .zip(
                event["digest"]
                    .as_str()
                    .filter(|digest| !digest.trim().is_empty()),
            )
            .zip(event["at"].as_u64())
            .map(|(((id, kind), digest), at)| (id, kind, digest, at))
        else {
            continue;
        };
        if at > now || at < retention {
            continue;
        }
        let start = if kind == "accepted" {
            None
        } else {
            active.get(id).map(|(_, start)| *start)
        };
        let evidence = Evidence {
            id: id.to_owned(),
            kind: kind.to_owned(),
            digest: digest.to_owned(),
            at,
            start,
        };
        let assigned_at_event = active.get(id).is_some_and(|(_, start)| *start <= at);
        let attributable = event["other"].as_str().is_some_and(|other| {
            other != id
                && !other.trim().is_empty()
                && (event["attributed"].as_bool().unwrap_or(false)
                    || assigned_at_event
                        && active.get(other).is_some_and(|(_, start)| *start <= at))
        });
        if kind == "accepted"
            || (evidence.progress() && assigned_at_event)
            || (evidence.interference() && attributable)
        {
            events.push(evidence);
        }
    }
    // A digest receives its earliest timestamp if a poll delivers it more than once.
    events.sort_by(|a, b| (a.at, a.key()).cmp(&(b.at, b.key())));
    let mut known: BTreeSet<_> = state.seen.iter().map(Evidence::key).collect();
    let mut fresh = Vec::new();
    for evidence in &events {
        if known.insert(evidence.key()) {
            fresh.push(evidence);
        }
    }
    let new_interference = fresh
        .iter()
        .any(|event| event.interference() && in_window(event.at, now, window));
    state.seen.extend(fresh.into_iter().cloned());
    state
        .seen
        .retain(|evidence| evidence.at >= retention || active.contains_key(evidence.id.as_str()));
    new_interference
}

fn admissions<'a>(
    ready: &[(&'a str, &'a Value)],
    active: &Assignments<'_>,
    slots: u64,
) -> Vec<&'a str> {
    if slots == 0 {
        return Vec::new();
    }
    let mut occupied: Vec<&Value> = active.values().map(|(scope, _)| *scope).collect();
    let mut admitted = Vec::new();
    for &(id, scope) in ready {
        if occupied.iter().all(|other| compatible(other, scope)) {
            admitted.push(id);
            occupied.push(scope);
            if admitted.len() as u64 == slots {
                break;
            }
        }
    }
    admitted
}

fn assignment_progress(
    id: &str,
    start: u64,
    now: u64,
    floor: u64,
    ttl: u64,
    evidence: &[Evidence],
) -> (bool, u64) {
    let mut intervals: Vec<_> = evidence
        .iter()
        .filter(|event| event.id == id && event.start == Some(start) && event.progress())
        .filter_map(|event| {
            let expiry = event.at.saturating_add(ttl);
            (expiry >= floor).then_some((event.at.max(floor), expiry.min(now), expiry))
        })
        .collect();
    intervals.sort_unstable();

    let mut idle = 0;
    let mut cursor = floor.max(start);
    let mut fresh = false;
    for (from, to, expiry) in intervals {
        idle += from.saturating_sub(cursor);
        cursor = cursor.max(to);
        fresh |= expiry >= now;
    }
    (fresh, idle + now.saturating_sub(cursor))
}

fn back_off(state: &mut State, now: u64, window: u64) {
    state.weak_windows = 0;
    state.baseline = None;
    state.backoffs = state.backoffs.saturating_add(1).min(3);
    state.backoff_until = now.saturating_add(window.saturating_mul(1 << state.backoffs));
    state.since = now;
}

fn in_window(at: u64, now: u64, window: u64) -> bool {
    at <= now && now - at < window
}

pub(crate) fn decide(input: &Value) -> Value {
    let now = number(input, "now", 0);
    let window = number(input, "window", DEFAULT_WINDOW).max(1);
    let ttl = number(input, "ttl", DEFAULT_TTL).max(1);
    let maximum = number(input, "ceiling", 1)
        .min(number(input, "budget", 1))
        .min(MAXIMUM_SLOTS);
    let active: Assignments<'_> = list(input, "active")
        .iter()
        .filter_map(|assignment| {
            let start = number(assignment, "start", now);
            id(assignment)
                .filter(|_| start <= now)
                .map(|id| (id, (&assignment["scope"], start)))
        })
        .collect();
    let mut ready_ids = BTreeSet::new();
    let ready: Vec<_> = list(input, "ready")
        .iter()
        .filter_map(|task| {
            id(task)
                .filter(|id| !active.contains_key(id) && ready_ids.insert(*id))
                .map(|id| (id, &task["scope"]))
        })
        .collect();
    let previous = &input["previous"];
    let previous_limit = number(previous, "limit", 0);
    let mut state: State = serde_json::from_value(previous["state"].clone()).unwrap_or_default();
    if previous_limit == 0 || state.since > now {
        state.since = now;
    }
    let count = active.len() as u64;
    let floor = now.saturating_sub(window);
    let retention = floor.saturating_sub(ttl);
    let new_interference = record_evidence(&mut state, input, &active, now, retention, window);

    let mut productive = 0;
    let mut mature = 0;
    let mut mature_productive = 0;
    let mut idle_slot_seconds = 0u64;
    for (id, (_, start)) in &active {
        let (fresh, idle) = assignment_progress(id, *start, now, floor, ttl, &state.seen);
        productive += u64::from(fresh);
        if now.saturating_sub(*start) >= window {
            mature += 1;
            mature_productive += u64::from(fresh);
        }
        idle_slot_seconds = idle_slot_seconds.saturating_add(idle);
    }
    let mut accepted = 0;
    let mut completed = BTreeSet::new();
    let mut interference_by_kind = BTreeMap::new();
    for event in state
        .seen
        .iter()
        .filter(|event| in_window(event.at, now, window))
    {
        if event.kind == "accepted" {
            accepted += 1;
            if !active.contains_key(event.id.as_str()) {
                completed.insert(event.id.as_str());
            }
        } else if event.interference() {
            *interference_by_kind.entry(event.kind.clone()).or_insert(0) += 1;
        }
    }
    let interference: u64 = interference_by_kind.values().sum();
    let completed = completed.len() as u64;

    let empty = active.is_empty() && ready.is_empty();
    let mut limit = if empty {
        0
    } else {
        previous_limit.max(1).min(maximum)
    };
    let mut reason = "hold";
    if empty {
        reason = "empty";
    } else if maximum == 0 {
        reason = "disabled";
    } else if new_interference {
        limit = limit.saturating_sub(1).max(1);
        reason = "interference";
        back_off(&mut state, now, window);
    } else if now < state.backoff_until {
        reason = "backoff";
    } else if now >= state.since.saturating_add(window) {
        // A completed assignment can occupy the slot during the measured window
        // even when the next decision sees that slot empty.
        let saturated = count <= limit && mature_productive + completed >= limit;
        let stalled = mature >= limit && mature_productive < limit;
        let marginal = state.baseline.is_none_or(|baseline| accepted > baseline);
        if limit > 1 && (stalled || saturated && !marginal) {
            state.weak_windows += 1;
            state.since = now;
            if state.weak_windows >= 2 {
                limit -= 1;
                reason = "plateau";
                back_off(&mut state, now, window);
            }
        } else if limit < maximum
            && saturated
            && admissions(&ready, &active, limit + 1 - count).len() as u64 == limit + 1 - count
        {
            limit += 1;
            reason = "grow";
            state.baseline = (accepted > 0).then_some(accepted);
            state.since = now;
            state.weak_windows = 0;
            state.backoffs = 0;
        } else if saturated {
            state.since = now;
            state.weak_windows = 0;
            state.baseline = state.baseline.or((accepted > 0).then_some(accepted));
        }
    }
    let admit = admissions(&ready, &active, limit.saturating_sub(count));
    let next = (limit > 0).then(|| {
        let checkpoint = state.since.saturating_add(window).max(state.backoff_until);
        if checkpoint > now {
            checkpoint
        } else {
            now.saturating_add(window)
        }
    });
    json!({
        "at": now, "limit": limit, "active": count, "productive": productive,
        "admit": admit, "reason": reason, "next": next, "state": state,
        "metrics": {"accepted": accepted, "interference": interference,
                    "interference_by_kind": interference_by_kind, "idle_slot_seconds": idle_slot_seconds}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(file: &str) -> Value {
        json!({"files":[file]})
    }

    fn task(id: &str, file: &str) -> Value {
        json!({"id":id,"start":0,"scope":scope(file)})
    }

    fn event(id: &str, at: u64, kind: &str, digest: &str) -> Value {
        json!({"id":id,"at":at,"kind":kind,"digest":digest})
    }

    fn input(
        now: u64,
        previous: Value,
        active: Vec<Value>,
        ready: Vec<Value>,
        events: Vec<Value>,
    ) -> Value {
        json!({"now":now,"ceiling":5,"budget":5,"window":10,"ttl":10,
               "previous":previous,"active":active,"ready":ready,"events":events})
    }

    #[test]
    fn empty_and_disabled_have_no_slots() {
        let empty = decide(&input(0, Value::Null, vec![], vec![], vec![]));
        assert_eq!(empty["limit"], 0);
        assert_eq!(empty["next"], Value::Null);
        let mut disabled = input(0, Value::Null, vec![], vec![task("a", "a.rs")], vec![]);
        disabled["budget"] = json!(0);
        assert_eq!(decide(&disabled)["admit"], json!([]));
        assert_eq!(decide(&disabled)["limit"], 0);
    }

    #[test]
    fn grows_by_one_per_productive_window_to_five() {
        let names = ["a", "b", "c", "d", "e"];
        let ready: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(index, name)| json!({"id":name,"start":index * 10,"scope":scope(name)}))
            .collect();
        let start = decide(&input(0, Value::Null, vec![], ready.clone(), vec![]));
        assert_eq!(start["admit"], json!(["a"]));
        let mut previous = start;
        for width in 1..=4 {
            let now = width as u64 * 10;
            let active = ready[..width].to_vec();
            let events = names[..width]
                .iter()
                .map(|name| event(name, now, "diff", &format!("diff-{now}")))
                .collect();
            previous = decide(&input(
                now,
                previous,
                active,
                ready[width..].to_vec(),
                events,
            ));
            assert_eq!(previous["limit"], width + 1);
            assert_eq!(previous["admit"], json!([names[width]]));
        }
    }

    #[test]
    fn replayed_evidence_heartbeats_and_future_events_leave_assignment_idle() {
        let a = task("a", "a.rs");
        let b = task("b", "b.rs");
        let first = decide(&input(
            3,
            Value::Null,
            vec![a.clone()],
            vec![b.clone()],
            vec![event("a", 2, "diff", "same")],
        ));
        assert_eq!(first["productive"], 1);
        let later = decide(&input(
            20,
            first,
            vec![a],
            vec![b],
            vec![
                event("a", 19, "diff", "same"),
                event("a", 20, "heartbeat", "heartbeat"),
                event("a", 21, "log", "future"),
            ],
        ));
        assert_eq!(later["productive"], 0);
        assert_eq!(later["limit"], 1);
        assert!(later["metrics"]["idle_slot_seconds"].as_u64().unwrap() > 0);
    }

    #[test]
    fn same_trace_expires_scaler_productivity_before_stale_progress() {
        use tixology::stale::{Snapshot, State, Thresholds, assess};

        let assignment = task("a", "a.rs");
        let checked = event("a", 2, "test", "verified-test");
        let original = decide(&input(
            3,
            Value::Null,
            vec![assignment.clone()],
            vec![],
            vec![checked.clone()],
        ));
        assert_eq!(original["productive"], 1);
        let events = vec![
            checked,
            event("a", 19, "test", "verified-test"),
            event("a", 20, "heartbeat", "alive"),
        ];
        let later = decide(&input(
            20,
            original,
            vec![assignment.clone()],
            vec![],
            events.clone(),
        ));
        assert_eq!(later["productive"], 0);
        let mut snapshot: Snapshot = serde_json::from_value(json!({
            "now": 20, "events": events,
            "active": [{"id": assignment["id"], "stage": "build", "start": assignment["start"],
                        "expires": 80, "worker": {"state": "running", "at": 20}}]
        }))
        .unwrap();
        let thresholds = Thresholds {
            idle: 30,
            ..Thresholds::default()
        };
        assert_eq!(assess(&snapshot, thresholds)[0].state, State::Progress);
        snapshot.now = 32;
        assert_eq!(assess(&snapshot, thresholds)[0].state, State::Stale);
    }

    #[test]
    fn rejects_unknown_and_conflicting_scope_and_allows_disjoint_regions() {
        let active = json!({"id":"a","start":0,"scope":{"regions":["f.rs#one"],"interfaces":["api"],"changes":["schema"]}});
        let ready = vec![
            json!({"id":"unknown"}),
            json!({"id":"file","scope":{"files":["f.rs"]}}),
            json!({"id":"region","scope":{"regions":["f.rs#one"]}}),
            json!({"id":"interface","scope":{"interfaces":["api"]}}),
            json!({"id":"change","scope":{"changes":["schema"]}}),
            json!({"id":"disjoint","scope":{"regions":["f.rs#two"]}}),
        ];
        let first = decide(&input(
            0,
            Value::Null,
            vec![active.clone()],
            ready.clone(),
            vec![],
        ));
        let result = decide(&input(
            10,
            first,
            vec![active],
            ready,
            vec![event("a", 10, "test", "pass")],
        ));
        assert_eq!(result["admit"], json!(["disjoint"]));
    }

    #[test]
    fn attributable_interference_drains_and_retries_after_backoff() {
        let a = task("a", "a.rs");
        let b = task("b", "b.rs");
        let c = task("c", "c.rs");
        let first = decide(&input(
            0,
            Value::Null,
            vec![a.clone()],
            vec![b.clone(), c.clone()],
            vec![],
        ));
        let trial = decide(&input(
            10,
            first,
            vec![a.clone()],
            vec![b.clone(), c.clone()],
            vec![event("a", 10, "test", "one")],
        ));
        let mut unrelated = event("a", 11, "review_retry", "retry");
        unrelated["other"] = json!("external");
        let mut attributed = event("a", 12, "invalidated", "other-worker-invalidated");
        attributed["other"] = json!("b");
        let result = decide(&input(
            12,
            trial,
            vec![a.clone(), b],
            vec![c.clone()],
            vec![unrelated, attributed],
        ));
        assert_eq!(result["limit"], 1);
        assert_eq!(result["active"], 2);
        assert_eq!(result["admit"], json!([]));
        assert_eq!(result["metrics"]["interference"], 1);
        let blocked = decide(&input(
            20,
            result,
            vec![a.clone()],
            vec![c.clone()],
            vec![event("a", 20, "test", "two")],
        ));
        assert_eq!(blocked["limit"], 1);
        let recovered = decide(&input(
            32,
            blocked,
            vec![a],
            vec![c],
            vec![event("a", 32, "test", "three")],
        ));
        assert_eq!(recovered["admit"], json!(["c"]));
    }

    #[test]
    fn leaves_a_new_assignment_one_stability_window_before_growing() {
        let ready = vec![task("b", "b.rs")];
        let first = decide(&input(
            0,
            Value::Null,
            vec![],
            vec![task("a", "a.rs")],
            vec![],
        ));
        let a = json!({"id":"a","start":20,"scope":scope("a.rs")});
        let observed = decide(&input(
            20,
            first,
            vec![a.clone()],
            ready.clone(),
            vec![event("a", 20, "diff", "changed")],
        ));
        assert_eq!(observed["admit"], json!([]));
        let stable = decide(&input(
            30,
            observed,
            vec![a],
            ready,
            vec![event("a", 30, "test", "passes")],
        ));
        assert_eq!(stable["admit"], json!(["b"]));
    }

    #[test]
    fn a_digest_from_a_previous_attempt_cannot_refresh_progress_on_retry() {
        let mut a = task("a", "a.rs");
        let first = decide(&input(
            3,
            Value::Null,
            vec![a.clone()],
            vec![],
            vec![event("a", 2, "diff", "same")],
        ));
        a["start"] = json!(19);
        let retry = decide(&input(
            20,
            first,
            vec![a],
            vec![task("b", "b.rs")],
            vec![event("a", 20, "diff", "same")],
        ));
        assert_eq!(retry["productive"], 0);
        assert_eq!(retry["admit"], json!([]));
    }

    #[test]
    fn attributed_retired_assignment_interference_only_drains_once() {
        let ready = vec![task("b", "b.rs"), task("c", "c.rs"), task("d", "d.rs")];
        let a = task("a", "a.rs");
        let mut previous = decide(&input(
            0,
            Value::Null,
            vec![a.clone()],
            ready.clone(),
            vec![],
        ));
        previous["limit"] = json!(3);
        let mut attributed = event("a", 3, "repair", "b-caused-repair");
        attributed["other"] = json!("retired");
        attributed["attributed"] = json!(true);
        let first = decide(&input(
            3,
            previous,
            vec![a.clone()],
            ready.clone(),
            vec![attributed.clone()],
        ));
        assert_eq!(first["limit"], 2);
        assert_eq!(first["metrics"]["interference_by_kind"]["repair"], 1);
        let duplicate = decide(&input(3, first, vec![a], ready, vec![attributed]));
        assert_eq!(duplicate["limit"], 2);
    }

    #[test]
    fn ready_ranking_applies_after_invalid_paths_and_whole_file_claims() {
        let a = json!({"id":"a","start":0,"scope":{"regions":["f.rs#one"]}});
        let ready = vec![
            task("alias", "./f.rs"),
            task("traversal", "dir/../f.rs"),
            json!({"id":"whole","scope":{"files":["f.rs"],"regions":["f.rs#two"]}}),
            json!({"id":"disjoint","scope":{"regions":["f.rs#two"]}}),
        ];
        let first = decide(&input(
            0,
            Value::Null,
            vec![a.clone()],
            ready.clone(),
            vec![],
        ));
        let result = decide(&input(
            10,
            first,
            vec![a],
            ready,
            vec![event("a", 10, "test", "pass")],
        ));
        assert_eq!(result["admit"], json!(["disjoint"]));
    }

    #[test]
    fn completion_does_not_grow_capacity_without_marginal_ready_work() {
        let a = task("a", "a.rs");
        let b = task("b", "b.rs");
        let start = decide(&input(0, Value::Null, vec![a], vec![b.clone()], vec![]));
        let completed = decide(&input(
            10,
            start,
            vec![],
            vec![b],
            vec![event("a", 10, "accepted", "receipt-a")],
        ));
        assert_eq!(completed["limit"], 1);
        assert_eq!(completed["admit"], json!(["b"]));
    }

    #[test]
    fn sustained_marginal_plateau_drops_limit_and_defers_readmission() {
        let a = task("a", "a.rs");
        let b = task("b", "b.rs");
        let c = task("c", "c.rs");
        let first = decide(&input(
            0,
            Value::Null,
            vec![a.clone()],
            vec![b.clone(), c.clone()],
            vec![],
        ));
        let trial = decide(&input(
            10,
            first,
            vec![a.clone()],
            vec![b.clone(), c.clone()],
            vec![event("completed-1", 10, "accepted", "one")],
        ));
        let samples = |now| {
            vec![
                event("completed-2", now, "accepted", &format!("receipt-{now}")),
                event("a", now, "test", &format!("test-a-{now}")),
                event("b", now, "test", &format!("test-b-{now}")),
            ]
        };
        let first_flat = decide(&input(
            20,
            trial,
            vec![a.clone(), b.clone()],
            vec![c.clone()],
            samples(20),
        ));
        assert_eq!(first_flat["limit"], 2);
        let plateau = decide(&input(30, first_flat, vec![a, b], vec![c], samples(30)));
        assert_eq!(plateau["limit"], 1);
        assert_eq!(plateau["reason"], "plateau");
        assert_eq!(plateau["admit"], json!([]));
    }

    #[derive(Debug)]
    struct WorkloadResult {
        accepted: usize,
        elapsed: u64,
        peak: usize,
        idle_slot_seconds: u64,
        interference: usize,
    }

    fn run_workload(fixed: Option<usize>, file_count: usize) -> WorkloadResult {
        let file = |id: usize| (id / 2) % file_count;
        let item = |id: usize, start: u64| json!({"id":id.to_string(),"start":start,"scope":scope(&file(id).to_string())});

        let mut previous = Value::Null;
        let mut pending: Vec<_> = (0..30).collect();
        let mut running: BTreeMap<usize, (u64, u64)> = BTreeMap::new();
        let mut conflicts = BTreeSet::new();
        let mut result = WorkloadResult {
            accepted: 0,
            elapsed: 0,
            peak: 0,
            idle_slot_seconds: 0,
            interference: 0,
        };
        for now in 0..=100 {
            let mut events = Vec::new();
            let mut occupied = BTreeMap::<usize, usize>::new();
            let mut completed = Vec::new();
            for (&id, (_, remaining)) in &mut running {
                if let Some(&other) = occupied.get(&file(id)) {
                    result.idle_slot_seconds += 1;
                    conflicts.insert((other, id));
                    let mut overlap =
                        event(&id.to_string(), now, "overlap", &format!("overlap-{other}"));
                    overlap["other"] = json!(other.to_string());
                    events.push(overlap);
                    continue;
                }
                occupied.insert(file(id), id);
                *remaining -= 1;
                if *remaining == 0 {
                    completed.push(id);
                    events.push(event(&id.to_string(), now, "accepted", "completion"));
                } else {
                    events.push(event(&id.to_string(), now, "diff", &remaining.to_string()));
                }
            }
            for id in completed {
                running.remove(&id);
                result.accepted += 1;
            }
            if pending.is_empty() && running.is_empty() {
                result.elapsed = now;
                result.interference = conflicts.len();
                return result;
            }

            let admitted = if let Some(width) = fixed {
                pending
                    .iter()
                    .take(width - running.len())
                    .copied()
                    .collect::<Vec<_>>()
            } else {
                let mut fixture = input(
                    now,
                    previous,
                    running
                        .iter()
                        .map(|(&id, &(start, _))| item(id, start))
                        .collect(),
                    pending.iter().map(|&id| item(id, now)).collect(),
                    events,
                );
                fixture["window"] = json!(3);
                fixture["ttl"] = json!(3);
                previous = decide(&fixture);
                list(&previous, "admit")
                    .iter()
                    .map(|id| id.as_str().unwrap().parse::<usize>().unwrap())
                    .collect()
            };
            for id in admitted {
                pending.retain(|pending| *pending != id);
                running.insert(id, (now, 3));
            }
            result.peak = result.peak.max(running.len());
        }
        panic!("workload did not finish within 100 simulated seconds");
    }

    #[test]
    fn compare_adaptive_and_fixed_limits_on_the_same_ranked_workload() {
        let adaptive = run_workload(None, 5);
        assert_eq!(adaptive.accepted, 30);
        assert_eq!(adaptive.interference, 0);
        assert!(adaptive.peak > 1);
        eprintln!("adaptive: {adaptive:?}");
        for limit in [1, 2, 5] {
            let fixed = run_workload(Some(limit), 5);
            assert_eq!(fixed.accepted, 30);
            assert_eq!(fixed.peak, limit);
            assert_eq!(fixed.interference == 0, limit == 1);
            eprintln!("fixed {limit}: {fixed:?}");
        }
    }
}
