namespace Tixology.Quality

structure Exact where
  numerator : Int
  denominator : Int

def point (value : Nat) : Exact := ⟨Int.ofNat value, 1⟩

def Exact.atLeast (value threshold : Exact) : Bool :=
  value.numerator * threshold.denominator >= threshold.numerator * value.denominator

def Exact.minus (value base : Exact) : Exact :=
  ⟨value.numerator * base.denominator - base.numerator * value.denominator,
   value.denominator * base.denominator⟩

def Exact.equal (left right : Exact) : Bool :=
  left.numerator * right.denominator == right.numerator * left.denominator

structure Weights where
  review : Nat
  maintainability : Nat
  tests : Nat
  documentation : Nat

structure Measures where
  reviews : List Nat
  maintainability : Nat
  tests : Nat
  documentation : Nat
  correctness : Nat

-- Rust checks value bounds, a nonempty review list and a weight sum of 100.
def weighted (weights : Weights) (value : Measures) : Exact :=
  let count := value.reviews.length
  let other := weights.maintainability * value.maintainability
    + weights.tests * value.tests + weights.documentation * value.documentation
  ⟨Int.ofNat (weights.review * value.reviews.sum + count * other), Int.ofNat (100 * count)⟩

inductive Mode where
  | absolute (target : Nat)
  | improvement (minimum : Nat)
  | nonRegression (tolerance : Nat)
  | absoluteOrImprovement (target minimum : Nat)
  | absoluteAndNonRegression (target tolerance : Nat)
  | ratcheting (minimum : Nat)

inductive Reason where
  | gate | conflict | floor | protectedRegression | comparison | score
  | absolute | improvement | nonRegression | absoluteAndNonRegression | ratcheting
  deriving BEq, DecidableEq

def scoreRule (mode : Mode) (current : Exact) (delta : Option Exact) : Reason :=
  let compare (threshold : Exact) (success : Reason) :=
    match delta with
    | none => .comparison
    | some change => if change.atLeast threshold then success else .score
  match mode with
  | .absolute target => if current.atLeast (point target) then .absolute else .score
  | .improvement minimum => compare (point minimum) .improvement
  | .nonRegression tolerance => compare ⟨-(Int.ofNat tolerance), 1⟩ .nonRegression
  | .absoluteOrImprovement target minimum =>
    if current.atLeast (point target) then .absolute else compare (point minimum) .improvement
  | .absoluteAndNonRegression target tolerance =>
    match delta with
    | none => .comparison
    | some change =>
      if current.atLeast (point target) && change.atLeast ⟨-(Int.ofNat tolerance), 1⟩ then
        .absoluteAndNonRegression
      else .score
  | .ratcheting minimum => if current.atLeast (point minimum) then .ratcheting else .score

def assess (gate conflict : Bool) (mode : Mode) (floor : Nat)
    (protectedOk : Option Bool) (current : Exact) (delta : Option Exact) : Reason :=
  if !gate then .gate
  else if conflict then .conflict
  else if !(current.atLeast (point floor)) then .floor
  else match protectedOk with
    | none => .comparison
    | some false => .protectedRegression
    | some true => scoreRule mode current delta

structure QualityVector where
  baseline : Option Measures
  candidate : Measures
  certain : Bool
  gate : Bool
  conflict : Bool
  mode : Mode
  floor : Nat
  protectedTolerance : Option Nat
  expected : Reason
  candidateScore : Option Exact

def QualityVector.matches (vector : QualityVector) : Bool :=
  let weights : Weights := ⟨50, 20, 20, 10⟩
  let baseline := if vector.certain then vector.baseline else none
  let current := weighted weights vector.candidate
  let delta := baseline.map (fun sample => current.minus (weighted weights sample))
  let protectedOk := match vector.protectedTolerance with
    | none => some true
    | some tolerance => baseline.map (fun sample =>
        vector.candidate.correctness + tolerance >= sample.correctness)
  let checked := assess vector.gate vector.conflict vector.mode vector.floor protectedOk current delta
  checked == vector.expected && (vector.candidateScore.all current.equal)

end Tixology.Quality
