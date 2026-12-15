use crate::{Failure, Operation};
use serde_json::json;

const MAX_ADAPTIVE_CANDIDATES: usize = 512;

#[derive(Default)]
pub(super) struct AdaptiveBuildScan {
    pub(super) lifecycle_configured: bool,
    examined: usize,
    #[cfg(feature = "workflow-role-preview")]
    scopes: adaptive::ActiveBuilderScopes,
}

impl AdaptiveBuildScan {
    pub(super) fn new(lifecycle_configured: bool) -> Self {
        Self {
            lifecycle_configured,
            ..Self::default()
        }
    }

    pub(super) fn page_size(&self, requested: usize) -> usize {
        // One lookahead distinguishes exhaustion from exceeding the bound.
        requested.min(MAX_ADAPTIVE_CANDIDATES - self.examined + 1)
    }

    pub(super) fn can_build(&mut self, op: &Operation<'_>, task: &str) -> Result<bool, Failure> {
        if self.examined == MAX_ADAPTIVE_CANDIDATES {
            return Err(Failure::new(
                413,
                "ordinary build queue exceeds the adaptive examination bound",
            ));
        }
        self.examined += 1;
        #[cfg(feature = "workflow-role-preview")]
        return op.adaptive_build_capacity_except(task, false, None, &mut self.scopes);
        #[cfg(not(feature = "workflow-role-preview"))]
        op.adaptive_build_has_capacity(task, false)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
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

    pub(super) fn schedule_has_capacity(
        &self,
        task: &str,
        stage: ScheduleStage,
        replacing_ordinary_lease: bool,
    ) -> Result<bool, Failure> {
        if !self.static_schedule_has_capacity(task, stage, replacing_ordinary_lease)? {
            return Ok(false);
        }
        match stage {
            ScheduleStage::Build => {
                self.adaptive_build_has_capacity(task, replacing_ordinary_lease)
            }
            #[cfg(feature = "workflow-role-preview")]
            ScheduleStage::Review | ScheduleStage::Integration => Ok(true),
        }
    }

    #[cfg(not(feature = "workflow-role-preview"))]
    pub(crate) fn adaptive_build_has_capacity(
        &self,
        task: &str,
        replacing_ordinary_lease: bool,
    ) -> Result<bool, Failure> {
        // Hosts without the preview policy can still enforce a pause or
        // admit one builder without evaluating scope conflicts.
        Ok(self
            .query(
                "SELECT 1 FROM workflow_phase_members member
                 JOIN workflow_schedule_scaling_limits limits USING (phase_id)
                 WHERE member.task_id = ?1 AND (
                    limits.build_limit = 0 OR EXISTS (
                        SELECT 1 FROM workflow_schedule_phase_leases lease
                        WHERE lease.phase_id = member.phase_id AND lease.stage = 'build'
                          AND lease.expires_at > ?2 AND (?3 = 0 OR lease.task_id != ?1)
                    )
                 ) LIMIT 1",
                &[
                    json!(task),
                    json!(self.now_micros),
                    json!(u8::from(replacing_ordinary_lease)),
                ],
            )?
            .is_empty())
    }

    fn static_schedule_has_capacity(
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

#[cfg(feature = "workflow-role-preview")]
mod scaling;

#[cfg(feature = "workflow-role-preview")]
mod adaptive;

#[cfg(feature = "workflow-role-preview")]
mod stale;
