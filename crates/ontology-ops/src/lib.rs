//! Layer 2 native ontology operations crate (`tixology-ontology-ops`).
//!
//! Covers batch Dev publication coordination, signed RDF transport verification,
//! sharded history reconstruction, Git/worktree ontology sync, 3-way ontology
//! merge preview, and staged ontology reading.

pub mod batch;
pub mod error;
pub mod fs_and_proc;
pub mod merge_preview;
pub mod publish;
pub mod read_staged;
pub mod sync;
pub mod transport;

pub use error::{OntologyOpsError, OntologyResult};
