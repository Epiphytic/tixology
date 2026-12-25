import OntologyDrift

namespace Tixology.OntologyDrift

private theorem isEmpty_append_eq {α : Type} (xs ys : List α) :
    (xs ++ ys).isEmpty = (xs.isEmpty && ys.isEmpty) := by
  cases xs <;> simp

private theorem isEmpty_flatMap_eq {α β : Type} (xs : List α) (f : α → List β) :
    (xs.flatMap f).isEmpty = xs.all (fun x => (f x).isEmpty) := by
  induction xs with
  | nil => simp
  | cons x xs ih => simp [List.flatMap_cons, isEmpty_append_eq, ih]

private theorem isEmpty_flatMap_ite_eq {α β : Type} (xs : List α) (p : α → Bool) (err : α → β) :
    (xs.flatMap (fun x => if p x then [] else [err x])).isEmpty = xs.all p := by
  rw [isEmpty_flatMap_eq]
  congr 1
  funext x
  cases p x <;> simp

private theorem isEmpty_ite_singleton {α : Type} (b : Bool) (err : α) :
    (if b then ([] : List α) else [err]).isEmpty = b := by
  cases b <;> simp

private theorem diagnoseOntologySummary_isEmpty (s : OntologySummary) :
    (diagnoseOntologySummary s).isEmpty = checkOntologySummary s := by
  unfold diagnoseOntologySummary
  cases checkOntologySummary s <;> simp

private theorem diagnoseSchemaRegistry_isEmpty (r : SchemaRegistry) :
    (diagnoseSchemaRegistry r).isEmpty = checkSchemaRegistry r := by
  unfold diagnoseSchemaRegistry checkSchemaRegistry
  simp [isEmpty_append_eq, isEmpty_ite_singleton]

private theorem diagnoseCapability_isEmpty (registeredSymbols : List String) (c : CapabilityEntry) :
    (diagnoseCapability registeredSymbols c).isEmpty = checkCapability registeredSymbols c := by
  unfold diagnoseCapability checkCapability
  simp only [isEmpty_append_eq, isEmpty_ite_singleton]
  congr 1
  cases hLinked : c.linkedToPluginOrHook
  · simp
  · cases hEmpty : c.expectedSymbols.isEmpty
    · simp only [Bool.not_true, Bool.not_false, Bool.true_and, Bool.false_or]
      exact isEmpty_flatMap_ite_eq c.expectedSymbols (fun sym => registeredSymbols.contains sym)
        (fun sym => DriftError.unregisteredImplementationSymbol c.id sym)
    · simp

private theorem diagnoseCodeLink_isEmpty (capabilities : List CapabilityEntry) (link : CodeLinkEntry) :
    (diagnoseCodeLink capabilities link).isEmpty = checkCodeLink capabilities link := by
  unfold diagnoseCodeLink checkCodeLink
  simp [isEmpty_append_eq, isEmpty_ite_singleton]

private theorem diagnosePlugin_isEmpty
    (policy : DriftPolicy)
    (schemas : SchemaRegistry)
    (capabilities : List CapabilityEntry)
    (registeredSymbols : List String)
    (p : PluginEntry) :
    (diagnosePlugin policy schemas capabilities registeredSymbols p).isEmpty =
      checkPlugin policy schemas capabilities registeredSymbols p := by
  unfold diagnosePlugin checkPlugin
  simp only [isEmpty_append_eq, isEmpty_ite_singleton, isEmpty_flatMap_ite_eq, Bool.and_assoc]

private theorem diagnoseEnabledPlugins_isEmpty
    (policy : DriftPolicy)
    (plugins : List PluginEntry)
    (enabledPlugins : List String) :
    (diagnoseEnabledPlugins policy plugins enabledPlugins).isEmpty =
      checkEnabledPlugins policy plugins enabledPlugins := by
  unfold diagnoseEnabledPlugins checkEnabledPlugins
  cases policy.requireEnabledPluginsRegistered
  · simp
  · simp [isEmpty_flatMap_ite_eq]

private theorem diagnoseHook_isEmpty (h : HookManifestEntry) :
    (diagnoseHook h).isEmpty = checkHook h := by
  unfold diagnoseHook checkHook
  rw [isEmpty_ite_singleton]

private theorem diagnoseHarnessMapping_isEmpty
    (hooks : List HookManifestEntry)
    (m : HarnessMappingEntry) :
    (diagnoseHarnessMapping hooks m).isEmpty = checkHarnessMapping hooks m := by
  unfold diagnoseHarnessMapping checkHarnessMapping
  simp [isEmpty_append_eq, isEmpty_ite_singleton, isEmpty_flatMap_ite_eq]

private theorem diagnoseHarnessCoverage_isEmpty
    (harnessIds : List String)
    (mappings : List HarnessMappingEntry) :
    (diagnoseHarnessCoverage harnessIds mappings).isEmpty = checkHarnessCoverage harnessIds mappings := by
  unfold diagnoseHarnessCoverage checkHarnessCoverage
  simp [isEmpty_flatMap_ite_eq]

private theorem diagnoseAgentTurnSkill_isEmpty (s : AgentTurnSkillEntry) :
    (diagnoseAgentTurnSkill s).isEmpty = checkAgentTurnSkill s := by
  unfold diagnoseAgentTurnSkill checkAgentTurnSkill
  simp [isEmpty_ite_singleton]

private theorem all_eq_false_of_mem {α : Type} {xs : List α} {p : α → Bool} {x : α}
    (hMem : x ∈ xs) (hFalse : p x = false) : xs.all p = false := by
  rw [Bool.eq_false_iff]
  intro hAll
  have hTrue := List.all_eq_true.mp hAll x hMem
  simp [hFalse] at hTrue

theorem diagnoseEmptyIffCheckTrue (policy : DriftPolicy) (snap : DriftSnapshot) :
    (diagnoseSnapshot policy snap).isEmpty = checkSnapshot policy snap := by
  unfold diagnoseSnapshot checkSnapshot
  simp only [isEmpty_append_eq, isEmpty_flatMap_eq,
    diagnoseOntologySummary_isEmpty,
    diagnoseSchemaRegistry_isEmpty,
    diagnoseCapability_isEmpty,
    diagnoseCodeLink_isEmpty,
    diagnosePlugin_isEmpty,
    diagnoseEnabledPlugins_isEmpty,
    diagnoseHook_isEmpty,
    diagnoseHarnessMapping_isEmpty,
    diagnoseHarnessCoverage_isEmpty,
    diagnoseAgentTurnSkill_isEmpty,
    Bool.and_assoc]

theorem missingDeclaredSkillFailsGate (policy : DriftPolicy) (snap : DriftSnapshot)
    (p : PluginEntry)
    (hMem : p ∈ snap.plugins)
    (hDeclared : p.skillDeclared = true)
    (hMissing : p.skillFilePresent = false) :
    checkSnapshot policy snap = false := by
  have hSkill : checkPluginSkill policy p = false := by
    simp [checkPluginSkill, hDeclared, hMissing]
  have hPlugin : checkPlugin policy snap.schemas snap.capabilities snap.registeredSymbols p = false := by
    simp [checkPlugin, hSkill]
  have hAll := all_eq_false_of_mem hMem hPlugin
  simp [checkSnapshot, hAll]

theorem enforcedSkillPolicyRejectsMissingSkill (policy : DriftPolicy) (snap : DriftSnapshot)
    (p : PluginEntry)
    (hReq : policy.requirePluginSkills = true)
    (hMem : p ∈ snap.plugins)
    (hConcrete : p.isTemplate = false)
    (hMissing : p.skillDeclared = false ∨ p.skillFilePresent = false) :
    checkSnapshot policy snap = false := by
  have hSkill : checkPluginSkill policy p = false := by
    cases hDecl : p.skillDeclared with
    | true =>
      cases hMissing with
      | inl hFalse => simp [hDecl] at hFalse
      | inr hFile => simp [checkPluginSkill, hDecl, hFile]
    | false =>
      simp [checkPluginSkill, hDecl, hConcrete, hReq]
  have hPlugin : checkPlugin policy snap.schemas snap.capabilities snap.registeredSymbols p = false := by
    simp [checkPlugin, hSkill]
  have hAll := all_eq_false_of_mem hMem hPlugin
  simp [checkSnapshot, hAll]

theorem phasedSkillPolicyPermitsUndeclaredSkill (policy : DriftPolicy) (p : PluginEntry)
    (hPhased : policy.requirePluginSkills = false)
    (hUndeclared : p.skillDeclared = false) :
    checkPluginSkill policy p = true := by
  simp [checkPluginSkill, hUndeclared, hPhased]

theorem mismatchedConfigFieldFailsGate (policy : DriftPolicy) (snap : DriftSnapshot)
    (p : PluginEntry) (k : List String)
    (hPluginMem : p ∈ snap.plugins)
    (hKeyMem : k ∈ p.referencedKeys)
    (hMismatch : checkPluginConfigKey snap.schemas p k = false) :
    checkSnapshot policy snap = false := by
  have hKeys := all_eq_false_of_mem hKeyMem hMismatch
  have hPlugin : checkPlugin policy snap.schemas snap.capabilities snap.registeredSymbols p = false := by
    simp [checkPlugin, hKeys]
  have hAll := all_eq_false_of_mem hPluginMem hPlugin
  simp [checkSnapshot, hAll]

theorem unregisteredHookEventFailsGate (policy : DriftPolicy) (snap : DriftSnapshot)
    (m : HarnessMappingEntry) (ev : String)
    (hMapMem : m ∈ snap.harnessMappings)
    (hEvMem : ev ∈ m.events)
    (hUnreg : snap.hooks.any (fun h => h.manifestPath == m.hookManifestPath && h.eventName == ev) = false) :
    checkSnapshot policy snap = false := by
  have hEvents := all_eq_false_of_mem (p := fun e => hasHook snap.hooks m.hookManifestPath e) hEvMem (by
    simpa [hasHook] using hUnreg)
  have hMap : checkHarnessMapping snap.hooks m = false := by
    simp [checkHarnessMapping, hEvents]
  have hAll := all_eq_false_of_mem hMapMem hMap
  simp [checkSnapshot, hAll]

theorem unregisteredPluginCapabilityFailsGate (policy : DriftPolicy) (snap : DriftSnapshot)
    (p : PluginEntry) (cid : String)
    (hPluginMem : p ∈ snap.plugins)
    (hCapMem : cid ∈ p.ontologyCapabilities)
    (hUnreg : snap.capabilities.any (fun c => c.id == cid) = false) :
    checkSnapshot policy snap = false := by
  have hCaps := all_eq_false_of_mem (p := fun id => hasCapability snap.capabilities id) hCapMem (by
    simpa [hasCapability] using hUnreg)
  have hPlugin : checkPlugin policy snap.schemas snap.capabilities snap.registeredSymbols p = false := by
    simp [checkPlugin, hCaps]
  have hAll := all_eq_false_of_mem hPluginMem hPlugin
  simp [checkSnapshot, hAll]

theorem unregisteredLinkedCapabilitySymbolFailsGate (policy : DriftPolicy) (snap : DriftSnapshot)
    (c : CapabilityEntry)
    (hCapMem : c ∈ snap.capabilities)
    (hLinked : c.linkedToPluginOrHook = true)
    (hBad : c.expectedSymbols.isEmpty = true ∨
      ∃ sym ∈ c.expectedSymbols, snap.registeredSymbols.contains sym = false) :
    checkSnapshot policy snap = false := by
  have hCap : checkCapability snap.registeredSymbols c = false := by
    cases hBad with
    | inl hEmpty =>
      simp [checkCapability, hLinked, hEmpty]
    | inr hMissing =>
      rcases hMissing with ⟨sym, hSymMem, hSymFalse⟩
      have hAllSyms := all_eq_false_of_mem hSymMem hSymFalse
      unfold checkCapability
      rw [hLinked, hAllSyms]
      simp
  have hAll := all_eq_false_of_mem hCapMem hCap
  simp [checkSnapshot, hAll]

theorem schemaParityMismatchFailsGate (policy : DriftPolicy) (snap : DriftSnapshot)
    (hMismatch : snap.schemas.centralSchemaMatchesRust = false ∨
      snap.schemas.pluginSchemaMatchesRust = false) :
    checkSnapshot policy snap = false := by
  have hSchema : checkSchemaRegistry snap.schemas = false := by
    cases hMismatch with
    | inl hCentral => simp [checkSchemaRegistry, checkSchemaParity, hCentral]
    | inr hPlugin => simp [checkSchemaRegistry, checkSchemaParity, hPlugin]
  simp [checkSnapshot, hSchema]

private theorem checkPluginSkill_monotone (policy : DriftPolicy) (p : PluginEntry)
    (hStrict : checkPluginSkill { requirePluginSkills := true, requireEnabledPluginsRegistered := true } p = true) :
    checkPluginSkill policy p = true := by
  unfold checkPluginSkill at hStrict ⊢
  cases hDecl : p.skillDeclared
  · simp only [hDecl] at hStrict ⊢
    cases hTmpl : p.isTemplate
    · simp_all
    · simp
  · simp only [hDecl] at hStrict ⊢
    exact hStrict

private theorem checkPlugin_monotone
    (policy : DriftPolicy)
    (schemas : SchemaRegistry)
    (capabilities : List CapabilityEntry)
    (registeredSymbols : List String)
    (p : PluginEntry)
    (hStrict : checkPlugin { requirePluginSkills := true, requireEnabledPluginsRegistered := true }
      schemas capabilities registeredSymbols p = true) :
    checkPlugin policy schemas capabilities registeredSymbols p = true := by
  unfold checkPlugin at hStrict ⊢
  simp only [Bool.and_eq_true] at hStrict ⊢
  rcases hStrict with ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩
  exact ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, checkPluginSkill_monotone policy p h6⟩, h7⟩, h8⟩

private theorem checkEnabledPlugins_monotone
    (policy : DriftPolicy)
    (plugins : List PluginEntry)
    (enabledPlugins : List String)
    (hStrict : checkEnabledPlugins { requirePluginSkills := true, requireEnabledPluginsRegistered := true }
      plugins enabledPlugins = true) :
    checkEnabledPlugins policy plugins enabledPlugins = true := by
  unfold checkEnabledPlugins at hStrict ⊢
  simp only [Bool.not_true, Bool.false_or] at hStrict
  cases policy.requireEnabledPluginsRegistered
  · simp
  · exact hStrict

theorem stricterPolicyMonotone (policy : DriftPolicy) (snap : DriftSnapshot)
    (hStrict : checkSnapshot { requirePluginSkills := true, requireEnabledPluginsRegistered := true } snap = true) :
    checkSnapshot policy snap = true := by
  unfold checkSnapshot at hStrict ⊢
  simp only [Bool.and_eq_true] at hStrict ⊢
  rcases hStrict with ⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩
  have h5' : snap.plugins.all (checkPlugin policy snap.schemas snap.capabilities snap.registeredSymbols) = true := by
    rw [List.all_eq_true] at h5 ⊢
    intro p hp
    exact checkPlugin_monotone policy snap.schemas snap.capabilities snap.registeredSymbols p (h5 p hp)
  exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5'⟩, checkEnabledPlugins_monotone policy snap.plugins snap.enabledPlugins h6⟩, h7⟩, h8⟩, h9⟩, h10⟩

#print axioms diagnoseEmptyIffCheckTrue
#print axioms missingDeclaredSkillFailsGate
#print axioms enforcedSkillPolicyRejectsMissingSkill
#print axioms phasedSkillPolicyPermitsUndeclaredSkill
#print axioms mismatchedConfigFieldFailsGate
#print axioms unregisteredHookEventFailsGate
#print axioms unregisteredPluginCapabilityFailsGate
#print axioms unregisteredLinkedCapabilitySymbolFailsGate
#print axioms schemaParityMismatchFailsGate
#print axioms stricterPolicyMonotone

end Tixology.OntologyDrift
