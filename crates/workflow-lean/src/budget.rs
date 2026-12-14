use std::fmt::Write;
use tixology_workflow::budget::{StopAction, charge, fits, stop};

pub fn render() -> String {
    let mut cases = "import Budget\nopen Tixology.Budget\n".to_string();
    for limit in 0..=8 {
        for charged in 0..=8 {
            for reserve in 0..=8 {
                let expected = fits([limit, 8, 8], [charged, 3, 2], [reserve, 4, 4]);
                writeln!(
                    &mut cases,
                    "#guard fits {limit} {charged} {reserve} == {expected}"
                )
                .unwrap();
            }
        }
    }
    for reservation in [0, 1, 100, 1_000_000_000_000] {
        for usage in [None, Some(0), Some(99), Some(1_000_000_000_000)] {
            let text = usage.map_or("none".to_owned(), |value| format!("(some {value})"));
            let actual = charge([reservation; 3], usage.map(|value| [value; 3]))[0];
            writeln!(&mut cases, "#guard charge {reservation} {text} == {actual}").unwrap();
        }
    }
    for diagnostic in [false, true] {
        for progress in [false, true] {
            let actual = match stop(diagnostic, progress) {
                StopAction::Continue => "continueWork",
                StopAction::Diagnose => "diagnose",
                StopAction::Suspend => "suspend",
            };
            writeln!(
                &mut cases,
                "#guard stop {diagnostic} {progress} == .{actual}"
            )
            .unwrap();
        }
    }
    cases
}
