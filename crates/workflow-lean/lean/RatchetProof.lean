import Ratchet

namespace Tixology.Ratchet

theorem floorMonotone (config : Configuration) (floor : Nat) (scores : List Nat) :
    floor ≤ floorAfter config floor scores := by
  unfold floorAfter
  split
  · exact Nat.le_max_left ..
  · exact Nat.le_refl _

private theorem minimumAtMostTarget (target : Nat) (scores : List Nat) :
    scores.foldr min target ≤ target := by
  induction scores with
  | nil => exact Nat.le_refl _
  | cons first rest ih => exact Nat.le_trans (Nat.min_le_right first _) ih

theorem floorAtMostTarget (config : Configuration) (floor : Nat) (scores : List Nat)
    (initial : floor ≤ config.target) : floorAfter config floor scores ≤ config.target := by
  unfold floorAfter
  split
  · exact Nat.max_le.mpr ⟨initial, minimumAtMostTarget config.target scores⟩
  · exact initial

private theorem minimumAtMostMember (target : Nat) (scores : List Nat) (score : Nat)
    (member : score ∈ scores) : scores.foldr min target ≤ score := by
  induction scores with
  | nil => simp at member
  | cons first rest ih =>
    rcases List.mem_cons.mp member with equal | inside
    · subst score
      exact Nat.min_le_left first _
    · exact Nat.le_trans (Nat.min_le_right first _) (ih inside)

theorem singleOutlierCannotRaiseFloor (config : Configuration) (floor : Nat) (scores : List Nat)
    (supported : floor ∈ scores) : floorAfter config floor scores = floor := by
  exact Nat.le_antisymm (by
    unfold floorAfter
    split
    · exact Nat.max_le.mpr ⟨Nat.le_refl _, minimumAtMostMember config.target scores floor supported⟩
    · exact Nat.le_refl _) (floorMonotone config floor scores)

theorem duplicateCannotAdvance (config : Configuration) (clock : Nat) (state : State)
    (input : Observation) (previous : Accepted)
    (found : state.accepted.find? (fun row => row.revision == input.revision) = some previous) :
    (record config clock state input).1 = state := by
  unfold record
  split
  · rfl
  · cases input.score <;> simp [found]

theorem changedSeriesClearsWindow (state : State) (series : Nat)
    (changed : state.series ≠ some series) : previousWindow state series = [] := by
  simp [previousWindow, changed]

#print axioms floorMonotone
#print axioms floorAtMostTarget
#print axioms singleOutlierCannotRaiseFloor
#print axioms duplicateCannotAdvance
#print axioms changedSeriesClearsWindow

end Tixology.Ratchet
