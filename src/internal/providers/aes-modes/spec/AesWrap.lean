import Init.Data.BitVec.Lemmas
import Init.Omega

namespace Abc.Spec.AesModes.Wrap

abbrev Word := BitVec 64
abbrev Pair := Word × Word
abbrev State := Word × List Word

def wrapStep (aes : Pair → Pair) (counter : Nat) (input : Pair) : Pair :=
  let (a, block) := aes input
  (a ^^^ BitVec.ofNat 64 counter, block)

def unwrapStep (inverse : Pair → Pair) (counter : Nat) (output : Pair) : Pair :=
  inverse (output.1 ^^^ BitVec.ofNat 64 counter, output.2)

theorem unwrap_step_wrap (aes inverse : Pair → Pair) (undo : ∀ input, inverse (aes input) = input)
    (counter : Nat) (input : Pair) :
    unwrapStep inverse counter (wrapStep aes counter input) = input := by
  cases h : aes input with
  | mk a block =>
    have correct := undo input
    rw [h] at correct
    simpa [unwrapStep, wrapStep, h, BitVec.xor_assoc] using correct

def wrapVisit (aes : Pair → Pair) (counter : Nat) (a : Word) : List Word → State
  | [] => (a, [])
  | block :: rest =>
    let step := wrapStep aes counter (a, block)
    let tail := wrapVisit aes (counter + 1) step.1 rest
    (tail.1, step.2 :: tail.2)

def unwrapVisit (inverse : Pair → Pair) (counter : Nat) (a : Word) : List Word → State
  | [] => (a, [])
  | block :: rest =>
    let tail := unwrapVisit inverse (counter + 1) a rest
    let step := unwrapStep inverse counter (tail.1, block)
    (step.1, step.2 :: tail.2)

theorem wrap_visit_width (aes : Pair → Pair) (counter : Nat) (a : Word) (blocks : List Word) :
    (wrapVisit aes counter a blocks).2.length = blocks.length := by
  induction blocks generalizing counter a with
  | nil => rfl
  | cons block rest ih => simp [wrapVisit, ih]

theorem unwrap_visit_wrap (aes inverse : Pair → Pair) (undo : ∀ input, inverse (aes input) = input)
    (counter : Nat) (a : Word) (blocks : List Word) :
    let wrapped := wrapVisit aes counter a blocks
    unwrapVisit inverse counter wrapped.1 wrapped.2 = (a, blocks) := by
  induction blocks generalizing counter a with
  | nil => rfl
  | cons block rest ih =>
    simp only [wrapVisit, unwrapVisit, ih, unwrap_step_wrap aes inverse undo]

def wrapRounds (aes : Pair → Pair) (width : Nat) : Nat → State → State
  | 0, state => state
  | rounds + 1, state =>
    let prior := wrapRounds aes width rounds state
    wrapVisit aes (rounds * width + 1) prior.1 prior.2

def unwrapRounds (inverse : Pair → Pair) (width : Nat) : Nat → State → State
  | 0, state => state
  | rounds + 1, state => unwrapRounds inverse width rounds
      (unwrapVisit inverse (rounds * width + 1) state.1 state.2)

theorem unwrap_rounds_wrap (aes inverse : Pair → Pair) (undo : ∀ input, inverse (aes input) = input)
    (width rounds : Nat) (state : State) :
    unwrapRounds inverse width rounds (wrapRounds aes width rounds state) = state := by
  induction rounds with
  | zero => rfl
  | succ rounds ih => simp [wrapRounds, unwrapRounds, unwrap_visit_wrap aes inverse undo, ih]

theorem kw_counter_fits (blocks round index : Nat)
    (size : blocks < 2^28) (column : index < blocks) (smallRound : round < 6) :
    round * blocks + index + 1 < 2^64 := by
  have bound := Nat.mul_le_mul_right blocks (show round ≤ 5 by omega)
  omega

#print axioms unwrap_step_wrap
#print axioms wrap_visit_width
#print axioms unwrap_visit_wrap
#print axioms unwrap_rounds_wrap
#print axioms kw_counter_fits

end Abc.Spec.AesModes.Wrap
