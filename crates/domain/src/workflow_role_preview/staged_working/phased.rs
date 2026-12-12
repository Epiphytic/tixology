use super::{EnrollmentBinding, Failure, Operation, StagedProfile, json};

pub(super) const COORDINATOR: &str =
    "https://tixology.dev/workflows/phased-coordinator#coordinator";

pub(super) fn has_phased_coordinator(digest: &str) -> bool {
    StagedProfile::working(digest) == Some(StagedProfile::PhasedCoordinator)
}

impl Operation<'_> {
    pub(crate) fn require_accepted_phased_owner(&self, task: &str) -> Result<(), Failure> {
        if self
            .query(
                "SELECT 1 FROM workflow_phased_current_owners
                 WHERE task_id = ?1 AND accepted_by IS NOT NULL",
                &[json!(task)],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "phased coordinator requires an accepted owning phase",
            ));
        }
        Ok(())
    }

    pub(super) fn is_phased_coordinator(&self, task: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 FROM workflow_phased_coordinator_owners
                 WHERE task_id = ?1 AND coordinator = ?2",
                &[json!(task), json!(self.req.principal)],
            )?
            .is_empty())
    }

    pub(super) fn phased_builder_slot_available(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<bool, Failure> {
        // Match the storage guard while returning an availability reason
        // through the normal signed claim and workflow status routes.
        Ok(!self
            .query(
                "SELECT 1 FROM workflow_phased_coordinator_owners owner
                 WHERE owner.task_id = ?1 AND NOT EXISTS (
                     SELECT 1 FROM workflow_phased_active_builders sibling
                     WHERE sibling.phase_id = owner.phase_id AND sibling.task_id != ?1
                       AND sibling.recorded_at <= ?2 AND sibling.active_until > ?2
                 )",
                &[json!(binding.task), json!(self.now_micros)],
            )?
            .is_empty())
    }
}
