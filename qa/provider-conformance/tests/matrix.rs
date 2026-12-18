#![cfg(all(
    feature = "cloud",
    feature = "kubernetes",
    feature = "localvm",
    feature = "terraform"
))]

mod support;
use support::*;

#[path = "matrix/optional.rs"]
mod optional;
