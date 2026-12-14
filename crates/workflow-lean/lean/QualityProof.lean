import Quality

namespace Tixology.Quality

theorem mandatoryGatePrecedes (conflict : Bool) (mode : Mode) (floor : Nat)
    (protectedOk : Option Bool) (score : Exact) (change : Option Exact) :
    assess false conflict mode floor protectedOk score change = .gate := rfl

theorem conflictPrecedesScore (mode : Mode) (floor : Nat)
    (protectedOk : Option Bool) (score : Exact) (change : Option Exact) :
    assess true true mode floor protectedOk score change = .conflict := rfl

theorem protectedRegressionPrecedes (mode : Mode) (floor : Nat)
    (score : Exact) (change : Option Exact)
    (enough : score.atLeast (point floor) = true) :
    assess true false mode floor (some false) score change = .protectedRegression := by
  simp [assess, enough]

theorem improvementNeedsComparison (score : Exact) (minimum : Nat) :
    scoreRule (.improvement minimum) score none = .comparison := rfl

theorem absoluteAlternativeWithoutComparison (score : Exact) (target minimum : Nat)
    (enough : score.atLeast (point target) = true) :
    scoreRule (.absoluteOrImprovement target minimum) score none = .absolute := by
  simp [scoreRule, enough]

#print axioms mandatoryGatePrecedes
#print axioms conflictPrecedesScore
#print axioms protectedRegressionPrecedes
#print axioms improvementNeedsComparison
#print axioms absoluteAlternativeWithoutComparison

end Tixology.Quality
