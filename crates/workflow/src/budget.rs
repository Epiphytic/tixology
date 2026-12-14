//! Bounded accounting for one workflow root. The host serializes ledger writes.

pub const MAX_USAGE: u64 = 1_000_000_000_000;
pub const MAX_ATTEMPTS: u64 = 256;
pub const MAX_CHILDREN: u64 = 64;
pub const MAX_DEPTH: u64 = 16;

/// Budget dimensions in tokens, millionths of a currency unit, and seconds.
pub type Usage = [u64; 3];

pub fn fits(total: Usage, charged: Usage, reserve: Usage) -> bool {
    total
        .into_iter()
        .zip(charged)
        .zip(reserve)
        .all(|((limit, used), next)| {
            limit
                .checked_sub(used)
                .is_some_and(|remaining| next <= remaining)
        })
}

pub fn charge(reserved: Usage, usage: Option<Usage>) -> Usage {
    usage.unwrap_or(reserved)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopAction {
    Continue,
    Diagnose,
    Suspend,
}

pub fn stop(had_diagnostic: bool, measured_progress: bool) -> StopAction {
    match (had_diagnostic, measured_progress) {
        (_, true) => StopAction::Continue,
        (false, false) => StopAction::Diagnose,
        (true, false) => StopAction::Suspend,
    }
}
