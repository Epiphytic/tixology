//! Portable serialization and navigation of authorized Tixology graphs.

#[cfg(feature = "navigation")]
pub mod navigation;
#[cfg(feature = "render")]
mod render;
#[cfg(feature = "render")]
pub use render::{RenderError, render};

#[cfg(feature = "render")]
pub mod managed_resources;
