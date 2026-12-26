import FleetSeparation

namespace Tixology.FleetSeparation

theorem disjointSignersImpliesThreePartySeparation (s : FleetSigners)
    (h : allSignersDisjoint s = true) :
    s.builder ≠ s.reviewer ∧ s.builder ≠ s.detachedIntegrator ∧ s.reviewer ≠ s.detachedIntegrator := by
  have h1 : listDistinct [s.builder, s.reviewer, s.reviewFixer, s.detachedIntegrator,
      s.releaseAgent, s.releaseTagKey, s.fleetOrchestrator, s.agentDoctor] = true := h
  unfold listDistinct at h1
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h1
  rcases h1 with ⟨hB, h2⟩
  unfold listDistinct at h2
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h2
  rcases h2 with ⟨hR, _⟩
  simp at hB hR
  exact ⟨hB.1, hB.2.2.1, hR.2.1⟩

theorem noSelfApproval (actor : String) (grants : RoleGrants) :
    canApproveDetachedReview actor actor grants = false := by
  simp [canApproveDetachedReview]

theorem noSelfCloseoutByOwner (owner reviewer acceptedHead observedHead : String)
    (grants : RoleGrants) :
    canCloseOutDetachedReview owner reviewer owner acceptedHead observedHead grants = false := by
  simp [canCloseOutDetachedReview]

theorem noSelfCloseoutByReviewer (owner reviewer acceptedHead observedHead : String)
    (grants : RoleGrants) :
    canCloseOutDetachedReview owner reviewer reviewer acceptedHead observedHead grants = false := by
  simp [canCloseOutDetachedReview]

theorem headChangeBlocksCloseout (owner reviewer integrator acceptedHead observedHead : String)
    (grants : RoleGrants)
    (hMoved : acceptedHead ≠ observedHead) :
    canCloseOutDetachedReview owner reviewer integrator acceptedHead observedHead grants = false := by
  simp [canCloseOutDetachedReview, hMoved]

theorem invalidateAcceptancePreservesTaskOpenAndRoutesToReviewFix
    (owner reviewer integrator acceptedHead observedHead : String)
    (grants : RoleGrants)
    (res : InvalidationResult)
    (hInv : invalidateAcceptance owner reviewer integrator acceptedHead observedHead grants = some res) :
    res.taskOpen = true ∧ res.reviewer = reviewer ∧ routeRequeued res.requeueReason = .reviewFixer := by
  unfold invalidateAcceptance at hInv
  split at hInv
  · cases hInv
    exact ⟨rfl, rfl, rfl⟩
  · cases hInv

theorem reviewFixCannotSelfApproveOrCloseout
    (owner reviewer integrator acceptedHead observedHead : String) :
    canApproveDetachedReview owner reviewer (canonicalGrants .reviewFixer) = false ∧
    canCloseOutDetachedReview owner reviewer integrator acceptedHead observedHead
      (canonicalGrants .reviewFixer) = false := by
  have hNoApprove : hasGrant (canonicalGrants .reviewFixer) .deliveryTask .approve = false := by decide
  have hNoWrite : hasGrant (canonicalGrants .reviewFixer) .deliveryTask .write = false := by decide
  simp [canApproveDetachedReview, canCloseOutDetachedReview, hNoApprove, hNoWrite]

theorem releaseAgentEnforcesAllowlistAndNoProdDeploy
    (role : FleetRole) (grants : RoleGrants) (repo : String) (repoId : Nat)
    (prodMode allowProdDeploy isolated : Bool)
    (hOk : canReleaseAgentExecute role grants repo repoId prodMode allowProdDeploy isolated = true) :
    role = .releaseAgent ∧ allowProdDeploy = false ∧ isolated = true ∧
      (prodMode = true → repo = officialRepository ∧ repoId = officialRepositoryId) := by
  unfold canReleaseAgentExecute at hOk
  simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_true, beq_iff_eq] at hOk
  rcases hOk with ⟨⟨⟨⟨⟨hRole, hNoProd⟩, hIso⟩, _⟩, _⟩, hAllow⟩
  have hRoleEq : role = .releaseAgent := by
    cases role <;> first | rfl | cases hRole
  refine ⟨hRoleEq, hNoProd, hIso, ?_⟩
  intro hProd
  rcases hAllow with hNotProd | ⟨hRepo, hId⟩
  · simp [hProd] at hNotProd
  · exact ⟨hRepo, hId⟩

theorem agentDoctorCannotMutateDelivery :
    doctorMayMutateDelivery (canonicalGrants .agentDoctor) = false := by
  decide

theorem externalCauseOrHumanHoldSuppressesBugFiling
    (hasExternalCause hasHumanHold hasHarnessSymptom : Bool)
    (hSuppress : hasExternalCause = true ∨ hasHumanHold = true) :
    classifyDoctor hasExternalCause hasHumanHold hasHarnessSymptom ≠ .fileHarnessBug := by
  rcases hSuppress with hExt | hHold
  · simp [classifyDoctor, hExt]
  · simp [classifyDoctor, hHold]

#print axioms disjointSignersImpliesThreePartySeparation
#print axioms noSelfApproval
#print axioms noSelfCloseoutByOwner
#print axioms noSelfCloseoutByReviewer
#print axioms headChangeBlocksCloseout
#print axioms invalidateAcceptancePreservesTaskOpenAndRoutesToReviewFix
#print axioms reviewFixCannotSelfApproveOrCloseout
#print axioms releaseAgentEnforcesAllowlistAndNoProdDeploy
#print axioms agentDoctorCannotMutateDelivery
#print axioms externalCauseOrHumanHoldSuppressesBugFiling

end Tixology.FleetSeparation
