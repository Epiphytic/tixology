//! Disposable archive qualification. No production backend or public API.

#[cfg(all(test, unix))]
mod fixture;
#[cfg(all(test, unix))]
mod object_store;
#[cfg(all(test, unix))]
mod tests;
