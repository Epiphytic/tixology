use crate::{Failure, Operation};
use serde_json::json;

#[derive(Clone, Copy)]
pub(super) enum ScheduleStage {
    Build,
    #[cfg(feature = "workflow-role-preview")]
    Review,
    #[cfg(feature = "workflow-role-preview")]
    Integration,
}

impl ScheduleStage {
    const fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            #[cfg(feature = "workflow-role-preview")]
            Self::Review => "review",
            #[cfg(feature = "workflow-role-preview")]
            Self::Integration => "integration",
        }
    }
}

impl Operation<'_> {
    pub(super) fn require_schedule_capacity(
        &self,
        task: &str,
        stage: ScheduleStage,
        replacing_ordinary_lease: bool,
    ) -> Result<(), Failure> {
        if !self.schedule_has_capacity(task, stage, replacing_ordinary_lease)? {
            return Err(Failure::new(
                409,
                "workflow phase schedule capacity is occupied",
            ));
        }
        Ok(())
    }

    fn schedule_has_capacity(
        &self,
        task: &str,
        stage: ScheduleStage,
        replacing_ordinary_lease: bool,
    ) -> Result<bool, Failure> {
        Ok(self
            .query(
                "SELECT 1 FROM workflow_phase_members member
             JOIN workflow_phase_schedule_policy policy USING (phase_id)
             JOIN workflow_schedule_phase_leases lease USING (phase_id)
             WHERE member.task_id = ?1 AND lease.expires_at > ?2
               AND (?4 = 0 OR lease.task_id != ?1)
             GROUP BY policy.phase_id
             HAVING COUNT(*) >= policy.parallelism OR SUM(lease.stage = ?3) >=
                 CASE ?3 WHEN 'build' THEN policy.build_limit WHEN 'review' THEN policy.review_limit
                         ELSE policy.integration_limit END",
                &[
                    json!(task),
                    json!(self.now_micros),
                    json!(stage.name()),
                    json!(u8::from(replacing_ordinary_lease)),
                ],
            )?
            .is_empty())
    }
}

#[cfg(feature = "workflow-role-preview")]
mod preview;
