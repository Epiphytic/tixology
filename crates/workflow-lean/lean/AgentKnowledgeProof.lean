import AgentKnowledge

namespace Tixology.AgentKnowledge

theorem proposalKeepsPinned (assignment : Assignment) (revision : Nat) :
    (propose assignment revision).pinned = assignment.pinned := rfl

theorem acknowledgeMatchesPending (assignment : Assignment) (revision : Nat) :
    acknowledge assignment revision =
      if assignment.pending = some revision then ⟨revision, none⟩ else assignment := by
  simp [acknowledge]

theorem resumeReturnsPinned (assignment : Assignment) (lease : Lease) (authorized digest : Bool)
    (generation revision now actual : Nat)
    (resumed : resume assignment lease authorized digest generation revision now = some actual) :
    actual = assignment.pinned := by
  unfold resume at resumed
  split at resumed <;> simp_all

theorem resumeRequiresCurrentAuthority (assignment : Assignment) (lease : Lease)
    (authorized digest : Bool) (generation revision now : Nat)
    (invalid : authorized = false ∨ generation ≠ lease.generation ∨
      revision ≠ assignment.pinned ∨ lease.expiresAt ≤ now) :
    resume assignment lease authorized digest generation revision now = none := by
  rcases invalid with denied | stale | superseded | expired
  · simp [resume, denied]
  · simp [resume, stale]
  · simp [resume, superseded]
  · simp [resume, Nat.not_lt.mpr expired]

theorem conflictStopsAction (rule information : Option Nat) :
    nextAction false rule information = .stop := rfl

theorem policyPrecedesInformation (rule : Nat) (information : Option Nat) :
    nextAction true (some rule) information = .rule rule := by
  cases information <;> rfl

theorem automaticAtMostOnce (delivered : List DeliveryKey) (key : DeliveryKey)
    (authorized required : Bool)
    (present : (deliver delivered key authorized required .automatic).1 = true) :
    (deliver (deliver delivered key authorized required .automatic).2
      key authorized required .automatic).1 = false := by
  simp only [deliver] at present ⊢
  simp [present]

theorem unseenMandatoryIsDelivered (delivered : List DeliveryKey) (key : DeliveryKey)
    (unseen : key ∉ delivered) :
    deliver delivered key true true .automatic = (true, key :: delivered) := by
  simp [deliver, unseen]

theorem automaticDoesNotInjectOptional (delivered : List DeliveryKey) (key : DeliveryKey)
    (authorized : Bool) : deliver delivered key authorized false .automatic = (false, delivered) := by
  simp [deliver]

theorem deliveryRequiresAuthority (delivered : List DeliveryKey) (key : DeliveryKey)
    (required : Bool) (mode : DeliveryMode) :
    deliver delivered key false required mode = (false, delivered) := by
  simp [deliver]

theorem explicitRereads (delivered : List DeliveryKey) (key : DeliveryKey) (required : Bool) :
    deliver delivered key true required .explicit = (true, key :: delivered) := rfl

theorem resetRestoresRequired (delivered : List DeliveryKey) (key : DeliveryKey) :
    (deliver (reset delivered key.session) key true true .automatic).1 = true := by
  simp [deliver, reset]

theorem resetPreservesOtherSessions (delivered : List DeliveryKey) (key : DeliveryKey) (session : Nat)
    (other : key.session ≠ session) : key ∈ reset delivered session ↔ key ∈ delivered := by
  simp [reset, other]

theorem hiddenRowsCannotChangeSearch (now : Nat) (generation : Option Nat) (offset size : Nat)
    (left right : List Memory) (same : visibleRecords now generation left = visibleRecords now generation right) :
    (search now generation offset size left).count = (search now generation offset size right).count ∧
    (search now generation offset size left).page = (search now generation offset size right).page := by
  simp [search, same]

theorem hiddenCandidateCannotAffectSearch (now : Nat) (generation : Option Nat) (offset size : Nat)
    (records : List Memory) (record : Memory) (hidden : visible now generation record = false) :
    search now generation offset size (record :: records) = search now generation offset size records := by
  simp [search, visibleRecords, hidden]

theorem pageContainsOnlyVisible (now : Nat) (generation : Option Nat) (offset size : Nat)
    (records : List Memory) (record : Memory)
    (inPage : record ∈ (search now generation offset size records).page) :
    visible now generation record = true := by
  unfold search at inPage
  have ranked := List.mem_of_mem_drop (List.mem_of_mem_take inPage)
  exact (List.mem_filter.mp (List.mem_mergeSort.mp ranked)).2

theorem expiredWithoutCleanup (now expiresAt : Nat) (generation : Option Nat) (record : Memory)
    (expiring : record.lifetime = .absolute expiresAt) (expired : expiresAt ≤ now) :
    (read now generation record).1 = none := by
  simp [read, visible, active, expiring, Nat.not_lt.mpr expired]

theorem previousGenerationHidden (now generation bound expiresAt : Nat) (record : Memory)
    (session : record.lifetime = .session bound expiresAt) (replaced : generation ≠ bound) :
    (read now (some generation) record).1 = none := by
  simp [read, visible, active, session, replaced]

theorem readNeverRenews (now : Nat) (generation : Option Nat) (record : Memory) :
    (read now generation record).2 = record := rfl

theorem collectionWaitsForGrace (now grace expiresAt : Nat) (record : Memory)
    (expiring : record.lifetime = .absolute expiresAt) (unmarked : record.endedAt = none)
    (before : now < expiresAt + grace) : collect now grace record = record := by
  simp [collect, collectable, expiring, unmarked, Nat.not_le.mpr before]

theorem collectionDoesNotChangeVisibility (now grace : Nat) (generation : Option Nat)
    (record : Memory) : visible now generation (collect now grace record) = visible now generation record := by
  unfold collect
  split <;> rfl

theorem collectionTargetsOnlyHidden (now grace : Nat) (generation : Option Nat) (record : Memory)
    (due : collectable now grace record = true) : visible now generation record = false := by
  cases ending : record.endedAt with
  | some date => simp [visible, ending]
  | none =>
    cases lifetime : record.lifetime with
    | absolute expiry =>
      have pastGrace : expiry + grace ≤ now := by simpa [collectable, ending, lifetime] using due
      have expired : expiry ≤ now := by omega
      simp [visible, active, lifetime, Nat.not_lt.mpr expired]
    | session | anchored | permanent => simp [collectable, ending, lifetime] at due

theorem collectionKeepsEvidenceAndId (now grace : Nat) (record : Memory) :
    (collect now grace record).evidence = record.evidence ∧
    (collect now grace record).audit = record.audit ∧
    idAvailable [collect now grace record] record.id = false := by
  unfold collect
  split <;> simp [idAvailable]

#print axioms proposalKeepsPinned
#print axioms acknowledgeMatchesPending
#print axioms resumeReturnsPinned
#print axioms resumeRequiresCurrentAuthority
#print axioms conflictStopsAction
#print axioms policyPrecedesInformation
#print axioms automaticAtMostOnce
#print axioms unseenMandatoryIsDelivered
#print axioms automaticDoesNotInjectOptional
#print axioms deliveryRequiresAuthority
#print axioms explicitRereads
#print axioms resetRestoresRequired
#print axioms resetPreservesOtherSessions
#print axioms hiddenRowsCannotChangeSearch
#print axioms hiddenCandidateCannotAffectSearch
#print axioms pageContainsOnlyVisible
#print axioms expiredWithoutCleanup
#print axioms previousGenerationHidden
#print axioms readNeverRenews
#print axioms collectionWaitsForGrace
#print axioms collectionDoesNotChangeVisibility
#print axioms collectionTargetsOnlyHidden
#print axioms collectionKeepsEvidenceAndId

end Tixology.AgentKnowledge
