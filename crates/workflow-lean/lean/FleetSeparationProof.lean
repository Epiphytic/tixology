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
    (owner reviewer integrator acceptedHead : String)
    (observedHead : Option String)
    (grants : RoleGrants)
    (res : InvalidationResult)
    (hInv : invalidateAcceptance owner reviewer integrator acceptedHead observedHead grants = some res) :
    res.taskOpen = true ∧ res.reviewer = reviewer ∧ routeRequeued res.requeueReason = .reviewFixer := by
  unfold invalidateAcceptance at hInv
  split at hInv <;> simp at hInv <;> rcases hInv with ⟨_, hEq⟩ <;> subst hEq <;> exact ⟨rfl, rfl, rfl⟩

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

theorem externalOnlySymptomsNeverFileBug
    (symptoms : List SymptomKind)
    (hOnlyExt : ∀ s ∈ symptoms, s ≠ .harnessBug) :
    (summarizeDoctorTick symptoms).harnessBugCount = 0 ∧
    (summarizeDoctorTick symptoms).filesBugProposal = false := by
  unfold summarizeDoctorTick
  have hZero : ((symptoms.map classifySymptom).filter (· == .harnessBug)).length = 0 := by
    induction symptoms with
    | nil => rfl
    | cons hd tl ih =>
      have hHead : hd ≠ .harnessBug := hOnlyExt hd (by simp)
      have hTail : ((tl.map classifySymptom).filter (· == .harnessBug)).length = 0 :=
        ih (fun s hs => hOnlyExt s (by simp [hs]))
      cases hd
      · change ((List.map classifySymptom tl).filter (· == .harnessBug)).length = 0
        exact hTail
      · change ((List.map classifySymptom tl).filter (· == .harnessBug)).length = 0
        exact hTail
      · exact absurd rfl hHead
  simp [hZero]

theorem independentHarnessBugStillFilesAlongsideExternal
    (symptoms : List SymptomKind)
    (hHasBug : SymptomKind.harnessBug ∈ symptoms) :
    (summarizeDoctorTick symptoms).filesBugProposal = true ∧
    (summarizeDoctorTick symptoms).backoffOnly = false := by
  unfold summarizeDoctorTick
  have hPos : 0 < ((symptoms.map classifySymptom).filter (· == .harnessBug)).length := by
    have hMem : SymptomClass.harnessBug ∈ (symptoms.map classifySymptom).filter (· == .harnessBug) := by
      rw [List.mem_filter]
      refine ⟨?_, by decide⟩
      rw [List.mem_map]
      exact ⟨.harnessBug, hHasBug, rfl⟩
    exact List.length_pos_of_mem hMem
  have hNe : ((symptoms.map classifySymptom).filter (· == .harnessBug)).length ≠ 0 :=
    Nat.ne_of_gt hPos
  simp [hPos, hNe]

#print axioms disjointSignersImpliesThreePartySeparation
#print axioms noSelfApproval
#print axioms noSelfCloseoutByOwner
#print axioms noSelfCloseoutByReviewer
#print axioms headChangeBlocksCloseout
#print axioms invalidateAcceptancePreservesTaskOpenAndRoutesToReviewFix
#print axioms reviewFixCannotSelfApproveOrCloseout
#print axioms releaseAgentEnforcesAllowlistAndNoProdDeploy
#print axioms agentDoctorCannotMutateDelivery
#print axioms externalOnlySymptomsNeverFileBug
#print axioms independentHarnessBugStillFilesAlongsideExternal

end Tixology.FleetSeparation
