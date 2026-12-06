//! The default window belongs to one interruption. A supervising process may
//! supply a shorter wall-clock budget shared by all operations in this process.
use std::{
    cell::Cell,
    sync::OnceLock,
    time::{Duration, Instant},
};

const DEFAULT: Duration = Duration::from_secs(15);
static CALLER: OnceLock<Option<(Instant, Duration)>> = OnceLock::new();

thread_local! {
    static ATTEMPT: Cell<Option<Instant>> = const { Cell::new(None) };
}

pub(crate) fn initialize() {
    CALLER.get_or_init(|| {
        let value = std::env::var("TIXOLOGY_RECOVERY_BUDGET_MS").ok()?;
        let limit = Duration::from_millis(value.parse::<u64>().ok()?).min(DEFAULT);
        Some((Instant::now(), limit))
    });
}

pub(crate) fn duration() -> Duration {
    CALLER
        .get()
        .copied()
        .flatten()
        .map_or(DEFAULT, |(_, limit)| limit)
}

pub(crate) fn deadline(started: Instant) -> Instant {
    let base = started + duration();
    inherited().map_or(base, |limit| base.min(limit))
}

/// A zero recovery budget still permits the initial operation.
fn inherited() -> Option<Instant> {
    let parent = CALLER
        .get()
        .copied()
        .flatten()
        .and_then(|(start, limit)| (!limit.is_zero()).then_some(start + limit));
    match (parent, ATTEMPT.get()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Signing, credential refresh and transport share the outer attempt deadline.
pub(crate) fn with_attempt<T>(limit: Option<Instant>, run: impl FnOnce(Option<Instant>) -> T) -> T {
    let limit = match (inherited(), limit) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let previous = ATTEMPT.replace(limit);
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ATTEMPT.set(self.0);
        }
    }
    let _scope = Restore(previous);
    run(limit)
}

/// Try once even when the budget is zero, and bound contention waits.
pub(crate) fn lock_file(
    lock: &std::fs::File,
    budget: Duration,
    operation: &'static str,
    busy_message: &'static str,
) -> Result<(), crate::CliError> {
    use crate::{execution_trace::recovery_event, failure};
    use std::fs::TryLockError;

    let started = Instant::now();
    let deadline = started + budget;
    let mut delay = Duration::from_millis(20);
    let mut contended = false;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                if contended {
                    recovery_event(operation, "lock_busy", started.elapsed(), "recovered");
                }
                return Ok(());
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(failure(error)),
        }
        contended = true;
        if Instant::now() < deadline {
            recovery_event(operation, "lock_busy", started.elapsed(), "retry");
            std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
        }
        if Instant::now() >= deadline {
            recovery_event(operation, "lock_busy", started.elapsed(), "exhausted");
            return Err(failure(busy_message));
        }
        delay = (delay * 2).min(Duration::from_millis(250));
    }
}
