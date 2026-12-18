use std::path::Path;

use tixology_agent_pool::{Identity, Pickup, Pool};

use crate::hosts::Authority;
use crate::local::{BUILDER, PROJECT, actor, once};

/// Separate synthetic model port. Only a new pool pickup can supply work.
/// This records each adapter call and produces the fixed fixture artifact.
pub struct Model<'a> {
    root: &'a Path,
    pub calls: u32,
}

impl<'a> Model<'a> {
    pub fn new(root: &'a Path) -> Self {
        Self { root, calls: 0 }
    }

    pub fn tick(
        &mut self,
        pool: &Pool<Authority>,
        work: Option<&Pickup>,
        now: u64,
    ) -> Option<Vec<u8>> {
        let status = pool.status(now).unwrap();
        let Some(pickup) = work else {
            assert_eq!((status.waiting, status.busy, status.held), (0, 0, 0));
            return None;
        };
        let binding = &pickup.binding;
        assert!(status.busy > 0);
        assert!(
            pool.custody(&binding.work_id)
                .is_some_and(|current| current == binding)
        );
        assert_eq!(binding.project, PROJECT);
        assert_eq!(binding.task, "build");
        assert_eq!(binding.identity, Identity::Pooled(binding.slot));
        assert_eq!(binding.exact.signer, actor(BUILDER));
        assert_eq!(pickup.receipt.task.id, binding.task);
        self.calls += 1;
        once(
            &self.root.join("model-calls").join(&binding.work_id),
            &binding.exact.operation_id,
        );
        Some(b"MS05 deterministic reviewed artifact\n".to_vec())
    }
}
