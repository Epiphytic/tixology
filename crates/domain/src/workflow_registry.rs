use std::fmt::Write;

use tixology_workflow::Package;

use crate::workflow_reviews::{ONTOLOGY_APPROVE, TECHNICAL_APPROVE};

pub(super) const ENROLL_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#enroll-transition";
pub(super) const SUBMIT_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#submit-transition";
pub(super) const PHASE_INTAKE: &str =
    "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const SUGGESTION_INTAKE: &str =
    "https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition";

pub(super) const SUGGESTION_WORKING_DIGEST: &str =
    "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73";
pub(super) const MERGE_RECOVERY_DIGEST: &str =
    "5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca";
pub(super) const TASK_APPROVAL_SUCCESSOR_DIGEST: &str =
    "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71";

/// Exact identities of the staged packages that can control an existing pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StagedProfile {
    Phase,
    BuilderClaim,
    Working,
    WorkingHeldSuccessor,
    SuggestionWorking,
    WorkingGatedSuccessor,
    PhasedCoordinator,
    MergeRecovery,
}

#[cfg(any(feature = "workflow-role-preview", test))]
struct StagedSource {
    digest: &'static str,
    source: &'static str,
    sha256: &'static str,
}

#[cfg(any(feature = "workflow-role-preview", test))]
impl StagedSource {
    fn matches(&self, source: &str) -> bool {
        use sha2::{Digest, Sha256};

        source == self.source && format!("{:x}", Sha256::digest(source.as_bytes())) == self.sha256
    }
}

// Registration of this source is supported. No staged pin or adapter is.
#[cfg(any(feature = "workflow-role-preview", test))]
const RECORDED_SUGGESTION: StagedSource = StagedSource {
    digest: "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4",
    source: include_str!("../../workflow/packages/suggestion-pool-lifecycle-preview.ttl"),
    sha256: "040d8076639e248fc37fd98c52edc7819a27a3bcb9731e6b9387ee15dd6ac992",
};

impl StagedProfile {
    const ALL: [Self; 8] = [
        Self::Phase,
        Self::BuilderClaim,
        Self::Working,
        Self::WorkingHeldSuccessor,
        Self::SuggestionWorking,
        Self::WorkingGatedSuccessor,
        Self::PhasedCoordinator,
        Self::MergeRecovery,
    ];

    pub(super) fn recognize(digest: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.digest() == digest)
    }

    const fn digest(self) -> &'static str {
        match self {
            Self::Phase => "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13",
            Self::BuilderClaim => {
                "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63"
            }
            Self::SuggestionWorking => SUGGESTION_WORKING_DIGEST,
            Self::MergeRecovery => MERGE_RECOVERY_DIGEST,
            Self::WorkingGatedSuccessor => TASK_APPROVAL_SUCCESSOR_DIGEST,
            Self::PhasedCoordinator => {
                "ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d"
            }
            Self::Working => "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91",
            Self::WorkingHeldSuccessor => {
                "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805"
            }
        }
    }

    #[cfg(any(feature = "workflow-role-preview", test))]
    fn source(self) -> StagedSource {
        let (source, sha256) = match self {
            Self::Phase => (
                include_str!("../../workflow/packages/predetermined-tree-lifecycle-preview.ttl"),
                "0f19db30b88a900fd8de808a762e6ef271a6287b996d0d54d338b3b14fd00db7",
            ),
            Self::BuilderClaim => (
                include_str!(
                    "../../workflow/packages/predetermined-tree-lifecycle-claim-preview.ttl"
                ),
                "a5b4d15033d3b823bd7d4fbc347053d3cb7ca253543a753a619ad513afe28641",
            ),
            Self::SuggestionWorking => (
                include_str!(
                    "../../workflow/tests/fixtures/suggestion-pool-lifecycle-working-hold-rework-preview.ttl"
                ),
                "381fee69fa83e3a53850efe72f8869cd79e29f17f3f9588763d9fca66d52b2f1",
            ),
            Self::Working => (
                include_str!(
                    "../../workflow/packages/predetermined-tree-lifecycle-working-preview.ttl"
                ),
                "16e1240f186c25346a048a4c3c0fa0858da0ec67e1df060d96ca4898873195c2",
            ),
            Self::WorkingHeldSuccessor => (
                include_str!(
                    "../../workflow/tests/fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl"
                ),
                "cfbb0fcad82f1d2e20bbf39e8a786b49dac42452492dc31c5c5442071f464490",
            ),
            Self::PhasedCoordinator => (
                include_str!("../../workflow/packages/phased-coordinator.ttl"),
                "8a8f30757b37fac528f8e7a8b4d5a403891a7b9fa22611dce17eb8b3ba4fc449",
            ),
            Self::MergeRecovery => (
                include_str!(
                    "../../workflow/packages/predetermined-tree-merge-recovery-preview.ttl"
                ),
                "1a04947d67c05090aa30c0fbeb2770423a7f9f740e79cf86eddfb27973b10319",
            ),
            Self::WorkingGatedSuccessor => (
                include_str!(
                    "../../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
                ),
                "89abb80caaab5aeed81d8ce21dfb8762d2bf3684d555d9c84635a52127c1381b",
            ),
        };
        StagedSource {
            digest: self.digest(),
            source,
            sha256,
        }
    }

    #[cfg(any(feature = "workflow-role-preview", test))]
    pub(super) fn matches_source(self, source: &str) -> bool {
        self.source().matches(source)
    }

    #[cfg(any(feature = "workflow-role-preview", test))]
    pub(super) fn qualified_on_build(self) -> bool {
        cfg!(feature = "workflow-role-preview")
            && (!self.supports_working_roles()
                || option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1"))
            && match self {
                Self::WorkingHeldSuccessor => {
                    option_env!("TIXOLOGY_LIFECYCLE_HELD_SUCCESSOR") == Some(self.digest())
                }
                Self::SuggestionWorking => {
                    option_env!("TIXOLOGY_LIFECYCLE_SUGGESTION_SUCCESSOR") == Some(self.digest())
                }
                Self::WorkingGatedSuccessor => {
                    option_env!("TIXOLOGY_LIFECYCLE_TASK_APPROVAL_SUCCESSOR") == Some(self.digest())
                }
                Self::PhasedCoordinator => {
                    option_env!("TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR") == Some(self.digest())
                }
                Self::MergeRecovery => {
                    option_env!("TIXOLOGY_LIFECYCLE_MERGE_RECOVERY") == Some(self.digest())
                }
                _ => true,
            }
    }

    pub(super) fn working_approval_gate(self) -> Option<bool> {
        match self {
            Self::Phase | Self::BuilderClaim => None,
            Self::Working
            | Self::WorkingHeldSuccessor
            | Self::SuggestionWorking
            | Self::PhasedCoordinator
            | Self::MergeRecovery => Some(false),
            Self::WorkingGatedSuccessor => Some(true),
        }
    }

    #[cfg(any(feature = "workflow-role-preview", test))]
    pub(super) fn supports_explicit_integration_hold(self) -> bool {
        matches!(
            self,
            Self::WorkingHeldSuccessor
                | Self::SuggestionWorking
                | Self::WorkingGatedSuccessor
                | Self::PhasedCoordinator
                | Self::MergeRecovery
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn working(digest: &str) -> Option<Self> {
        Self::recognize(digest).filter(|profile| profile.supports_working_roles())
    }

    pub(super) fn supports_working_roles(self) -> bool {
        self.working_approval_gate().is_some()
    }

    #[cfg(any(feature = "workflow-role-preview", test))]
    pub(super) fn intake_transition(self) -> &'static str {
        self.intake().0
    }

    fn intake(self) -> (&'static str, WorkflowAdapter) {
        match self {
            Self::SuggestionWorking => (SUGGESTION_INTAKE, WorkflowAdapter::Suggestion),
            Self::Phase
            | Self::BuilderClaim
            | Self::Working
            | Self::WorkingHeldSuccessor
            | Self::WorkingGatedSuccessor
            | Self::PhasedCoordinator
            | Self::MergeRecovery => (PHASE_INTAKE, WorkflowAdapter::Phase),
        }
    }

    #[cfg(any(feature = "workflow-role-preview", test))]
    pub(super) fn initial_state(self) -> &'static str {
        match self {
            Self::SuggestionWorking => {
                "https://tixology.dev/workflows/reviewed-build#suggestion-review"
            }
            Self::Phase
            | Self::BuilderClaim
            | Self::Working
            | Self::WorkingHeldSuccessor
            | Self::WorkingGatedSuccessor
            | Self::PhasedCoordinator
            | Self::MergeRecovery => "https://tixology.dev/workflows/reviewed-build#design-scoped",
        }
    }

    pub(super) fn step(self, transition: &str) -> Option<(WorkflowAdapter, u64)> {
        let (intake, adapter) = self.intake();
        match transition {
            transition if transition == intake => Some((adapter, 1)),
            ENROLL_TRANSITION => Some((WorkflowAdapter::Enrollment, 2)),
            _ => None,
        }
    }
}

#[cfg(any(feature = "workflow-role-preview", test))]
pub(super) fn exact_staged_source(digest: &str, source: &str) -> bool {
    if let Some(profile) = StagedProfile::recognize(digest) {
        return profile.matches_source(source);
    }
    RECORDED_SUGGESTION.digest == digest && RECORDED_SUGGESTION.matches(source)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdapterFamily {
    Phase,
    Suggestion,
    #[cfg(feature = "workflow-role-preview")]
    RolePreview,
    #[cfg(feature = "workflow-role-preview")]
    ReviewedRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    ReworkRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    IntegrationRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    HoldRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    AuthorizationRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    BuildDispatchRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    SingleParentIntegrationRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    CloseoutRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    ChangedHeadRolePreview,
    #[cfg(feature = "workflow-role-preview")]
    PhaseChildRolePreview,
}

#[derive(Clone, Copy)]
pub(super) enum WorkflowAdapter {
    Phase,
    Suggestion,
    Enrollment,
    Artifact,
    OntologyReview,
    TechnicalReview,
}

impl WorkflowAdapter {
    pub(super) fn is_artifact_review(self) -> bool {
        matches!(self, Self::OntologyReview | Self::TechnicalReview)
    }
}

impl AdapterFamily {
    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn is_role_preview(self) -> bool {
        matches!(
            self,
            Self::RolePreview
                | Self::ReviewedRolePreview
                | Self::ReworkRolePreview
                | Self::IntegrationRolePreview
                | Self::HoldRolePreview
                | Self::AuthorizationRolePreview
                | Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn is_review_role_preview(self) -> bool {
        matches!(
            self,
            Self::ReviewedRolePreview
                | Self::ReworkRolePreview
                | Self::IntegrationRolePreview
                | Self::HoldRolePreview
                | Self::AuthorizationRolePreview
                | Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn supports_rework(self) -> bool {
        matches!(
            self,
            Self::ReworkRolePreview
                | Self::IntegrationRolePreview
                | Self::HoldRolePreview
                | Self::AuthorizationRolePreview
                | Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn supports_build_dispatch(self) -> bool {
        matches!(
            self,
            Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn supports_hosted_integration(self) -> bool {
        matches!(
            self,
            Self::IntegrationRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn supports_single_parent_integration(self) -> bool {
        matches!(
            self,
            Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn supports_closeout(self) -> bool {
        matches!(
            self,
            Self::CloseoutRolePreview | Self::ChangedHeadRolePreview | Self::PhaseChildRolePreview
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn supports_changed_head(self) -> bool {
        matches!(
            self,
            Self::ChangedHeadRolePreview | Self::PhaseChildRolePreview
        )
    }

    pub(super) fn intake_transition(self) -> &'static str {
        match self {
            Self::Phase => PHASE_INTAKE,
            Self::Suggestion => SUGGESTION_INTAKE,
            #[cfg(feature = "workflow-role-preview")]
            Self::RolePreview
            | Self::ReviewedRolePreview
            | Self::ReworkRolePreview
            | Self::IntegrationRolePreview
            | Self::HoldRolePreview
            | Self::AuthorizationRolePreview
            | Self::BuildDispatchRolePreview
            | Self::SingleParentIntegrationRolePreview
            | Self::CloseoutRolePreview
            | Self::ChangedHeadRolePreview
            | Self::PhaseChildRolePreview => PHASE_INTAKE,
        }
    }

    pub(super) fn adapter(self, transition: &str) -> Option<WorkflowAdapter> {
        match (self, transition) {
            (Self::Phase, PHASE_INTAKE) => Some(WorkflowAdapter::Phase),
            (Self::Suggestion, SUGGESTION_INTAKE) => Some(WorkflowAdapter::Suggestion),
            #[cfg(feature = "workflow-role-preview")]
            (
                Self::RolePreview
                | Self::ReviewedRolePreview
                | Self::ReworkRolePreview
                | Self::IntegrationRolePreview
                | Self::HoldRolePreview
                | Self::AuthorizationRolePreview
                | Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview,
                PHASE_INTAKE,
            ) => Some(WorkflowAdapter::Phase),
            #[cfg(feature = "workflow-role-preview")]
            (
                Self::RolePreview
                | Self::ReviewedRolePreview
                | Self::ReworkRolePreview
                | Self::IntegrationRolePreview
                | Self::HoldRolePreview
                | Self::AuthorizationRolePreview
                | Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview,
                ENROLL_TRANSITION,
            ) => Some(WorkflowAdapter::Enrollment),
            #[cfg(feature = "workflow-role-preview")]
            (
                Self::RolePreview
                | Self::ReviewedRolePreview
                | Self::ReworkRolePreview
                | Self::IntegrationRolePreview
                | Self::HoldRolePreview
                | Self::AuthorizationRolePreview
                | Self::BuildDispatchRolePreview
                | Self::SingleParentIntegrationRolePreview
                | Self::CloseoutRolePreview
                | Self::ChangedHeadRolePreview
                | Self::PhaseChildRolePreview,
                _,
            ) => None,
            (_, ENROLL_TRANSITION) => Some(WorkflowAdapter::Enrollment),
            (_, SUBMIT_TRANSITION) => Some(WorkflowAdapter::Artifact),
            (_, ONTOLOGY_APPROVE) => Some(WorkflowAdapter::OntologyReview),
            (_, TECHNICAL_APPROVE) => Some(WorkflowAdapter::TechnicalReview),
            _ => None,
        }
    }
}

#[cfg(feature = "workflow-role-preview")]
pub(super) const PREVIEW_DIGEST: &str =
    "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd";

#[cfg(feature = "workflow-role-preview")]
pub(super) const REVIEWED_PREVIEW_DIGEST: &str =
    "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";

#[cfg(feature = "workflow-role-preview")]
pub(super) const REWORK_PREVIEW_DIGEST: &str =
    "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";

#[cfg(feature = "workflow-role-preview")]
pub(super) const INTEGRATION_PREVIEW_DIGEST: &str =
    "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524";

#[cfg(feature = "workflow-role-preview")]
pub(super) const HOLD_PREVIEW_DIGEST: &str =
    "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582";

#[cfg(feature = "workflow-role-preview")]
pub(super) const AUTHORIZATION_PREVIEW_DIGEST: &str =
    "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91";

#[cfg(feature = "workflow-role-preview")]
pub(super) const BUILD_DISPATCH_PREVIEW_DIGEST: &str =
    "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254";

#[cfg(feature = "workflow-role-preview")]
pub(super) const SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST: &str =
    "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32";

#[cfg(feature = "workflow-role-preview")]
pub(super) const CLOSEOUT_PREVIEW_DIGEST: &str =
    "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311";

#[cfg(feature = "workflow-role-preview")]
pub(super) const CHANGED_HEAD_PREVIEW_DIGEST: &str =
    "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c";

#[cfg(feature = "workflow-role-preview")]
pub(super) const PHASE_CHILD_PREVIEW_DIGEST: &str =
    "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";

#[cfg(feature = "workflow-role-preview")]
pub(super) fn changed_head_preview_digest(digest: &str) -> bool {
    role_preview_family(digest).is_some_and(AdapterFamily::supports_changed_head)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn closeout_preview_digest(digest: &str) -> bool {
    role_preview_family(digest).is_some_and(AdapterFamily::supports_closeout)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn single_parent_integration_preview_digest(digest: &str) -> bool {
    role_preview_family(digest).is_some_and(AdapterFamily::supports_single_parent_integration)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn build_dispatch_preview_digest(digest: &str) -> bool {
    role_preview_family(digest).is_some_and(AdapterFamily::supports_build_dispatch)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn integration_preview_digest(digest: &str) -> bool {
    role_preview_family(digest).is_some_and(AdapterFamily::supports_hosted_integration)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn role_preview_family(digest: &str) -> Option<AdapterFamily> {
    PREVIEWS
        .iter()
        .find(|entry| entry.digest == digest)
        .map(|entry| entry.family)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn rework_preview_digest(digest: &str) -> bool {
    role_preview_family(digest).is_some_and(AdapterFamily::supports_rework)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn preview_attempt_adapter(family: Option<AdapterFamily>, transition: &str) -> bool {
    family.is_some_and(AdapterFamily::is_role_preview) && transition == SUBMIT_TRANSITION
}

struct PackageIdentity {
    iri: &'static str,
    version: &'static str,
    digest: &'static str,
    contract: &'static str,
    family: AdapterFamily,
}

// These identities qualify the released adapter contracts independently of the current bundle.
const HISTORICAL: &[PackageIdentity] = &[
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "1.0.0",
        digest: "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
        contract: "5fe4fc4550931d9ea05fc587e1eab62af1660895f397816fa59b4991379d63f5",
        family: AdapterFamily::Phase,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/suggestion-pool",
        version: "1.0.0",
        digest: "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36",
        contract: "40e98f610a11dd075aa787999357b6b3bfb8a37a0718803e13c46f67259c8a8c",
        family: AdapterFamily::Suggestion,
    },
];

#[cfg(feature = "workflow-role-preview")]
const PREVIEWS: &[PackageIdentity] = &[
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.1",
        digest: PREVIEW_DIGEST,
        contract: "a716c7a01ee677969593210b5a02893a895951c34def1ce172de3d67d562d952",
        family: AdapterFamily::RolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.2",
        digest: REVIEWED_PREVIEW_DIGEST,
        contract: "105591b5fb72efa093b36bc1d1a941fb89087f2137efbeb6ea16e07bb768dd1d",
        family: AdapterFamily::ReviewedRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.3",
        digest: REWORK_PREVIEW_DIGEST,
        contract: "b6c5b4785251124aa8492506bb256016c51ceefd6b477d8a91dbfc23546ac7fa",
        family: AdapterFamily::ReworkRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.4",
        digest: INTEGRATION_PREVIEW_DIGEST,
        contract: "1b5e38c9f17df95d1a48417b269f2e4938c2d76ddfd9e89d4b3c420b1a98fa7c",
        family: AdapterFamily::IntegrationRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.5",
        digest: HOLD_PREVIEW_DIGEST,
        contract: "6422e302a43f14cae15da56a5a2a6a3b8cdda72a8dbedbb05b8a883610d08c66",
        family: AdapterFamily::HoldRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.6",
        digest: AUTHORIZATION_PREVIEW_DIGEST,
        contract: "32c360a40466c3f901f314532d4c24bfab78846a83d0d6c7e1d123156924e9d7",
        family: AdapterFamily::AuthorizationRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.7",
        digest: BUILD_DISPATCH_PREVIEW_DIGEST,
        contract: "69b09aaadd3af18c8ff9d7372703e676a04f2b3fd518eb83b7ec15555d1da4e4",
        family: AdapterFamily::BuildDispatchRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.8",
        digest: SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST,
        contract: "e19db3c2e3a2d8effae248af8905cbdc070a6084ae57d64f78cf75110b5ee039",
        family: AdapterFamily::SingleParentIntegrationRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.9",
        digest: CLOSEOUT_PREVIEW_DIGEST,
        contract: "7dbb11023baf83364c7b9a30dc2c11913601cb2da49111b0f0af0e26547ea6e3",
        family: AdapterFamily::CloseoutRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.10",
        digest: CHANGED_HEAD_PREVIEW_DIGEST,
        contract: "8ee7aa6baabb4a4a3aba1b7b589a334ff98ebb91c157d8a0f9ce33b5df5a6a3a",
        family: AdapterFamily::ChangedHeadRolePreview,
    },
    PackageIdentity {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "2.0.0-role-lease-preview.11",
        digest: PHASE_CHILD_PREVIEW_DIGEST,
        contract: "8ee7aa6baabb4a4a3aba1b7b589a334ff98ebb91c157d8a0f9ce33b5df5a6a3a",
        family: AdapterFamily::PhaseChildRolePreview,
    },
];

pub(super) fn family_for_digest(digest: &str) -> Option<AdapterFamily> {
    HISTORICAL
        .iter()
        .find(|entry| entry.digest == digest)
        .map(|entry| entry.family)
}

pub(super) fn qualified_family(package: &Package) -> Option<AdapterFamily> {
    let contract = hex_digest(package.contract_digest());
    #[cfg(feature = "workflow-role-preview")]
    if let Some(entry) = PREVIEWS.iter().find(|entry| {
        entry.iri == package.id()
            && entry.version == package.version()
            && entry.contract == contract
            && entry.digest == hex_digest(package.digest())
    }) {
        return Some(entry.family);
    }
    let project = project_version(package.version());
    HISTORICAL.iter().find_map(|entry| {
        (entry.iri == package.id()
            && entry.contract == contract
            && (project
                || (entry.version == package.version()
                    && entry.digest == hex_digest(package.digest()))))
        .then_some(entry.family)
    })
}

pub(super) fn project_version(version: &str) -> bool {
    version
        .split_once("+project.")
        .is_some_and(|(base, label)| {
            base.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && !base.contains('+')
                && !label.is_empty()
                && !label.contains('+')
        })
}

pub(super) fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
#[path = "workflow_registry_tests.rs"]
mod tests;
