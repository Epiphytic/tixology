namespace Tixology.OntologyDrift

inductive PluginKind where
  | harness
  | cloud
  | sandbox
  | bridge
  deriving BEq, DecidableEq, Repr

inductive DriftError where
  | ontologyIntegrityViolation
  | schemaParityMismatch
  | centralConfigInvalid
  | invalidPluginManifest (pluginId : String)
  | unregisteredPlugin (pluginId : String)
  | unsupportedPluginKind (pluginId : String)
  | mismatchedConfigSection (pluginId : String) (sectionPath : String)
  | mismatchedConfigField (pluginId : String) (configPath : String)
  | missingPluginSkill (pluginId : String)
  | missingAgentTurnSkill (skillName : String)
  | invalidHarnessMapping (harnessId : String)
  | missingHarnessMapping (harnessId : String)
  | unregisteredHookEvent (harnessId : String) (eventName : String)
  | missingHookScript (eventName : String)
  | unregisteredCapability (source : String) (capabilityId : String)
  | incompleteCapability (capabilityId : String)
  | unregisteredImplementationSymbol (source : String) (symbolRef : String)
  | brokenCodeLink (capabilityId : String) (path : String)
  deriving BEq, DecidableEq, Repr

structure DriftPolicy where
  requirePluginSkills : Bool := false
  requireEnabledPluginsRegistered : Bool := false
  deriving BEq, DecidableEq, Repr

structure OntologySummary where
  vocabularyComplete : Bool
  allRefsResolved : Bool
  allEvidenceFilesExist : Bool
  withinStatementBudget : Bool
  specificationStatementCount : Nat
  vocabularyStatementCount : Nat
  capabilityCount : Nat
  deriving BEq, DecidableEq, Repr

structure SchemaRegistry where
  centralSchemaMatchesRust : Bool
  pluginSchemaMatchesRust : Bool
  centralConfigValid : Bool
  topSections : List String
  concretePaths : List (List String)
  wildcardSections : List (List String)
  harnessIds : List String
  pluginKinds : List PluginKind
  manifestSectionPrefixes : List String
  deriving BEq, DecidableEq, Repr

structure CapabilityEntry where
  id : String
  hasParent : Bool
  implementedPaths : List String
  verifiedPaths : List String
  linkedToPluginOrHook : Bool
  allImplementedExist : Bool
  allVerifiedExist : Bool
  expectedSymbols : List String
  deriving BEq, DecidableEq, Repr

structure PluginEntry where
  id : String
  kind : PluginKind
  kindValid : Bool := true
  isTemplate : Bool
  manifestValid : Bool
  registeredInRust : Bool
  configSection : String
  configSectionSegments : List String
  referencedKeys : List (List String)
  pluginSchemaKeys : List (List String)
  skillDeclared : Bool
  skillFilePresent : Bool
  entrypointRef : String
  entrypointRegistered : Bool
  ontologyCapabilities : List String
  deriving BEq, DecidableEq, Repr

structure HookManifestEntry where
  manifestPath : String
  eventName : String
  hasScripts : Bool
  allScriptsExist : Bool
  deriving BEq, DecidableEq, Repr

structure HarnessMappingEntry where
  harnessId : String
  hookManifestPath : String
  valid : Bool
  events : List String
  deriving BEq, DecidableEq, Repr

structure AgentTurnSkillEntry where
  name : String
  skillFilePresent : Bool
  deriving BEq, DecidableEq, Repr

structure CodeLinkEntry where
  capabilityId : String
  path : String
  pathExists : Bool
  deriving BEq, DecidableEq, Repr

structure DriftSnapshot where
  ontology : OntologySummary
  schemas : SchemaRegistry
  capabilities : List CapabilityEntry
  codeLinks : List CodeLinkEntry
  plugins : List PluginEntry
  enabledPlugins : List String
  hooks : List HookManifestEntry
  harnessMappings : List HarnessMappingEntry
  agentTurnSkills : List AgentTurnSkillEntry
  registeredSymbols : List String
  deriving BEq, DecidableEq, Repr

def statementBudgetLimit : Nat := 20480

def isPrefixOf : List String → List String → Bool
  | [], _ => true
  | _ :: _, [] => false
  | x :: xs, y :: ys => x == y && isPrefixOf xs ys

def isStrictPrefixOf : List String → List String → Bool
  | [], _ :: _ => true
  | [], [] => false
  | _ :: _, [] => false
  | x :: xs, y :: ys => x == y && isStrictPrefixOf xs ys

def isUnderWildcard (wildcards : List (List String)) (segments : List String) : Bool :=
  wildcards.any (fun prefixSegs => isStrictPrefixOf prefixSegs segments)

def joinDot : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ "." ++ joinDot xs

def allPluginKinds : List PluginKind :=
  [.harness, .cloud, .sandbox, .bridge]

def checkOntologySummary (s : OntologySummary) : Bool :=
  s.vocabularyComplete &&
  s.allRefsResolved &&
  s.allEvidenceFilesExist &&
  s.withinStatementBudget &&
  (s.specificationStatementCount ≤ statementBudgetLimit) &&
  (s.vocabularyStatementCount ≤ statementBudgetLimit) &&
  (s.capabilityCount > 0)

def diagnoseOntologySummary (s : OntologySummary) : List DriftError :=
  if checkOntologySummary s then [] else [.ontologyIntegrityViolation]

def checkSchemaParity (r : SchemaRegistry) : Bool :=
  r.centralSchemaMatchesRust &&
  r.pluginSchemaMatchesRust &&
  r.manifestSectionPrefixes.all (fun p => r.topSections.contains p) &&
  allPluginKinds.all (fun k => r.pluginKinds.contains k)

def checkSchemaRegistry (r : SchemaRegistry) : Bool :=
  checkSchemaParity r && r.centralConfigValid

def diagnoseSchemaRegistry (r : SchemaRegistry) : List DriftError :=
  (if checkSchemaParity r then [] else [.schemaParityMismatch]) ++
  (if r.centralConfigValid then [] else [.centralConfigInvalid])

def checkConfigSectionValid (r : SchemaRegistry) (segments : List String) : Bool :=
  match segments with
  | [] => false
  | [single] =>
      r.topSections.contains single ||
      r.concretePaths.contains [single] ||
      isUnderWildcard r.wildcardSections [single]
  | _ =>
      r.concretePaths.contains segments ||
      isUnderWildcard r.wildcardSections segments

def checkPluginConfigKey (r : SchemaRegistry) (p : PluginEntry) (keySegs : List String) : Bool :=
  if isUnderWildcard r.wildcardSections p.configSectionSegments then
    p.pluginSchemaKeys.contains keySegs
  else
    r.concretePaths.contains (p.configSectionSegments ++ keySegs)

def checkPluginSkill (policy : DriftPolicy) (p : PluginEntry) : Bool :=
  if p.skillDeclared then
    p.skillFilePresent
  else if !p.isTemplate && policy.requirePluginSkills then
    false
  else
    true

def hasCapability (capabilities : List CapabilityEntry) (cid : String) : Bool :=
  capabilities.any (fun c => c.id == cid)

def hasHook (hooks : List HookManifestEntry) (manifestPath eventName : String) : Bool :=
  hooks.any (fun h => h.manifestPath == manifestPath && h.eventName == eventName)

def hasPlugin (plugins : List PluginEntry) (pluginId : String) : Bool :=
  plugins.any (fun p => !p.isTemplate && p.id == pluginId && p.registeredInRust)

def hasHarnessMapping (mappings : List HarnessMappingEntry) (harnessId : String) : Bool :=
  mappings.any (fun m => m.harnessId == harnessId)

def checkCapabilityComplete (c : CapabilityEntry) : Bool :=
  c.hasParent &&
  !c.implementedPaths.isEmpty &&
  !c.verifiedPaths.isEmpty &&
  c.allImplementedExist &&
  c.allVerifiedExist

def diagnoseCapability (registeredSymbols : List String) (c : CapabilityEntry) : List DriftError :=
  let completeness := if checkCapabilityComplete c then [] else [.incompleteCapability c.id]
  let symbolErrors :=
    if !c.linkedToPluginOrHook then []
    else if c.expectedSymbols.isEmpty then [.unregisteredImplementationSymbol c.id "<none>"]
    else c.expectedSymbols.flatMap fun sym =>
      if registeredSymbols.contains sym then []
      else [.unregisteredImplementationSymbol c.id sym]
  completeness ++ symbolErrors

def checkCapability (registeredSymbols : List String) (c : CapabilityEntry) : Bool :=
  checkCapabilityComplete c &&
  (!c.linkedToPluginOrHook ||
    (!c.expectedSymbols.isEmpty && c.expectedSymbols.all (fun sym => registeredSymbols.contains sym)))

def diagnoseCodeLink (capabilities : List CapabilityEntry) (link : CodeLinkEntry) : List DriftError :=
  (if hasCapability capabilities link.capabilityId then []
   else [.unregisteredCapability link.path link.capabilityId]) ++
  (if link.pathExists then []
   else [.brokenCodeLink link.capabilityId link.path])

def checkCodeLink (capabilities : List CapabilityEntry) (link : CodeLinkEntry) : Bool :=
  hasCapability capabilities link.capabilityId && link.pathExists

def diagnosePlugin
    (policy : DriftPolicy)
    (schemas : SchemaRegistry)
    (capabilities : List CapabilityEntry)
    (registeredSymbols : List String)
    (p : PluginEntry) : List DriftError :=
  (if p.manifestValid then [] else [.invalidPluginManifest p.id]) ++
  (if p.registeredInRust then [] else [.unregisteredPlugin p.id]) ++
  (if p.kindValid && schemas.pluginKinds.contains p.kind then [] else [.unsupportedPluginKind p.id]) ++
  (if checkConfigSectionValid schemas p.configSectionSegments then []
   else [.mismatchedConfigSection p.id p.configSection]) ++
  (p.referencedKeys.flatMap fun keySegs =>
    if checkPluginConfigKey schemas p keySegs then []
    else [.mismatchedConfigField p.id (p.configSection ++ "." ++ joinDot keySegs)]) ++
  (if checkPluginSkill policy p then [] else [.missingPluginSkill p.id]) ++
  (if p.entrypointRegistered && registeredSymbols.contains p.entrypointRef then []
   else [.unregisteredImplementationSymbol p.id p.entrypointRef]) ++
  (p.ontologyCapabilities.flatMap fun cid =>
    if hasCapability capabilities cid then []
    else [.unregisteredCapability p.id cid])

def checkPlugin
    (policy : DriftPolicy)
    (schemas : SchemaRegistry)
    (capabilities : List CapabilityEntry)
    (registeredSymbols : List String)
    (p : PluginEntry) : Bool :=
  p.manifestValid &&
  p.registeredInRust &&
  p.kindValid && schemas.pluginKinds.contains p.kind &&
  checkConfigSectionValid schemas p.configSectionSegments &&
  p.referencedKeys.all (fun keySegs => checkPluginConfigKey schemas p keySegs) &&
  checkPluginSkill policy p &&
  (p.entrypointRegistered && registeredSymbols.contains p.entrypointRef) &&
  p.ontologyCapabilities.all (fun cid => hasCapability capabilities cid)

def diagnoseEnabledPlugins
    (policy : DriftPolicy)
    (plugins : List PluginEntry)
    (enabledPlugins : List String) : List DriftError :=
  if !policy.requireEnabledPluginsRegistered then []
  else enabledPlugins.flatMap fun pid =>
    if hasPlugin plugins pid then [] else [.unregisteredPlugin pid]

def checkEnabledPlugins
    (policy : DriftPolicy)
    (plugins : List PluginEntry)
    (enabledPlugins : List String) : Bool :=
  !policy.requireEnabledPluginsRegistered ||
  enabledPlugins.all (fun pid => hasPlugin plugins pid)

def diagnoseHook (h : HookManifestEntry) : List DriftError :=
  if h.hasScripts && h.allScriptsExist then [] else [.missingHookScript h.eventName]

def checkHook (h : HookManifestEntry) : Bool :=
  h.hasScripts && h.allScriptsExist

def diagnoseHarnessMapping
    (hooks : List HookManifestEntry)
    (m : HarnessMappingEntry) : List DriftError :=
  (if m.valid then [] else [.invalidHarnessMapping m.harnessId]) ++
  (m.events.flatMap fun ev =>
    if hasHook hooks m.hookManifestPath ev then [] else [.unregisteredHookEvent m.harnessId ev])

def checkHarnessMapping
    (hooks : List HookManifestEntry)
    (m : HarnessMappingEntry) : Bool :=
  m.valid && m.events.all (fun ev => hasHook hooks m.hookManifestPath ev)

def diagnoseHarnessCoverage
    (harnessIds : List String)
    (mappings : List HarnessMappingEntry) : List DriftError :=
  harnessIds.flatMap fun hid =>
    if hasHarnessMapping mappings hid then [] else [.missingHarnessMapping hid]

def checkHarnessCoverage
    (harnessIds : List String)
    (mappings : List HarnessMappingEntry) : Bool :=
  harnessIds.all (fun hid => hasHarnessMapping mappings hid)

def diagnoseAgentTurnSkill (s : AgentTurnSkillEntry) : List DriftError :=
  if s.skillFilePresent then [] else [.missingAgentTurnSkill s.name]

def checkAgentTurnSkill (s : AgentTurnSkillEntry) : Bool :=
  s.skillFilePresent

def diagnoseSnapshot (policy : DriftPolicy) (snap : DriftSnapshot) : List DriftError :=
  diagnoseOntologySummary snap.ontology ++
  diagnoseSchemaRegistry snap.schemas ++
  snap.capabilities.flatMap (diagnoseCapability snap.registeredSymbols) ++
  snap.codeLinks.flatMap (diagnoseCodeLink snap.capabilities) ++
  snap.plugins.flatMap (diagnosePlugin policy snap.schemas snap.capabilities snap.registeredSymbols) ++
  diagnoseEnabledPlugins policy snap.plugins snap.enabledPlugins ++
  snap.hooks.flatMap diagnoseHook ++
  snap.harnessMappings.flatMap (diagnoseHarnessMapping snap.hooks) ++
  diagnoseHarnessCoverage snap.schemas.harnessIds snap.harnessMappings ++
  snap.agentTurnSkills.flatMap diagnoseAgentTurnSkill

def checkSnapshot (policy : DriftPolicy) (snap : DriftSnapshot) : Bool :=
  checkOntologySummary snap.ontology &&
  checkSchemaRegistry snap.schemas &&
  snap.capabilities.all (checkCapability snap.registeredSymbols) &&
  snap.codeLinks.all (checkCodeLink snap.capabilities) &&
  snap.plugins.all (checkPlugin policy snap.schemas snap.capabilities snap.registeredSymbols) &&
  checkEnabledPlugins policy snap.plugins snap.enabledPlugins &&
  snap.hooks.all checkHook &&
  snap.harnessMappings.all (checkHarnessMapping snap.hooks) &&
  checkHarnessCoverage snap.schemas.harnessIds snap.harnessMappings &&
  snap.agentTurnSkills.all checkAgentTurnSkill

end Tixology.OntologyDrift
