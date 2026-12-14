import Std.Tactic

namespace Tixology.Budget

def fits (limit charged reserve : Nat) : Bool :=
  decide (charged + reserve ≤ limit)

def charge (reservation : Nat) (usage : Option Nat) : Nat :=
  usage.getD reservation

inductive Next where
  | continueWork | diagnose | suspend
  deriving BEq

def stop (hadDiagnostic progress : Bool) : Next :=
  if progress then .continueWork else if hadDiagnostic then .suspend else .diagnose

theorem admissionPreservesCeiling (limit charged reserve : Nat)
    (accepted : fits limit charged reserve = true) : charged + reserve ≤ limit := by
  simpa [fits] using accepted

theorem lastReservationSerializes (limit charged reserve : Nat)
    (exact : charged + reserve = limit) (positive : 0 < reserve) :
    fits limit (charged + reserve) reserve = false := by
  simp [fits, exact, positive]

theorem unknownConservesCharge (reservation : Nat) : charge reservation none = reservation := rfl

theorem overrunBlocks (limit usage reserve : Nat) (exceeded : limit < usage) :
    fits limit (charge reserve (some usage)) reserve = false := by
  have blocked : ¬ usage + reserve ≤ limit := by omega
  simp [fits, charge, blocked]

theorem repeatWithoutProgressSuspends : stop true false = .suspend := rfl

#print axioms admissionPreservesCeiling
#print axioms lastReservationSerializes
#print axioms unknownConservesCharge
#print axioms overrunBlocks
#print axioms repeatWithoutProgressSuspends

end Tixology.Budget
