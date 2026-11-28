import ScryptDeriveSource
import Init.Data.Nat.Power2.Lemmas
import Init.Data.BitVec.Lemmas

namespace Abc.Refine.Scrypt.Source

open Abc.Spec.Scrypt.Functional

def parameterLayout (cost r parallel : Nat) : DeriveParameters :=
  let stride := 128 * r
  let input := stride * parallel
  let table := stride * cost
  ⟨cost, stride, input, table, input + table + stride⟩

private def parametersOrdered (cost r parallel : Nat) : Except ParametersError DeriveParameters :=
  let layout := parameterLayout cost r parallel
  if cost ≤ 1 then .error .invalidParameters
  else if cost.isPowerOfTwo then
    if r = 0 then .error .invalidParameters
    else if parallel = 0 then .error .invalidParameters
    else if (BitVec.ofNat 64 cost).ctz.toNat ≥ min (r * 16) (2^64 - 1) then .error .invalidParameters
    else if layout.stride < 2^64 then
      if layout.inputBytes < 2^64 then
        if layout.inputBytes > (2^32 - 1) * 32 then .error .invalidParameters
        else if layout.tableBytes < 2^64 then
          if layout.inputBytes + layout.tableBytes < 2^64 ∧ layout.workspaceBytes < 2^64 then
            if layout.workspaceBytes > 2^63 - 1 then .error .memorySize
            else .ok layout
          else .error .memorySize
        else .error .memorySize
      else .error .memorySize
    else .error .memorySize
  else .error .invalidParameters

/-- The lowered constructor retains the order of profile checks, checked machine
arithmetic, the PBKDF2 limit and the final Rust slice-size guard. -/
theorem sourceParametersNew_ordered (cost r parallel : Nat) :
    sourceParametersNew cost r parallel = parametersOrdered cost r parallel := by
  unfold sourceParametersNew parametersOrdered
  simp only [Nat.ne_zero_and_sub_one_eq_zero_iff_isPowerOfTwo] <;> rfl

private theorem ctz_power (exponent : Nat) (fits : exponent < 64) :
    (BitVec.ofNat 64 (2^exponent)).ctz.toNat = exponent := by
  let word := BitVec.ofNat 64 (2^exponent)
  have powerFits : 2^exponent < 2^64 := Nat.pow_lt_pow_of_lt Nat.one_lt_two fits
  have value : word.toNat = 2^exponent := Nat.mod_eq_of_lt powerFits
  have nonzero : word ≠ 0 := by
    intro zero
    have equal := congrArg BitVec.toNat zero
    rw [value] at equal
    exact Nat.ne_of_gt (Nat.two_pow_pos exponent) equal
  have bit := BitVec.getLsbD_true_ctz_of_ne_zero nonzero
  change (BitVec.ofNat 64 (2^exponent)).getLsbD word.ctz.toNat = true at bit
  have identified : word.ctz.toNat < 64 ∧ exponent = word.ctz.toNat := by
    simpa [BitVec.getLsbD_ofNat, Nat.testBit_two_pow] using bit
  exact identified.2.symm

def ParametersAccepted (cost r parallel : Nat) : Prop :=
  0 < r ∧ 0 < parallel ∧
  (∃ exponent, cost = 2^(exponent+1) ∧ exponent+1 < 64 ∧ exponent+1 < 16*r) ∧
  (parameterLayout cost r parallel).inputBytes ≤ (2^32 - 1) * 32 ∧
  (parameterLayout cost r parallel).workspaceBytes ≤ 2^63 - 1

/-- Every accepted source result has the exact dimensions used by derive. -/
theorem sourceParametersNew_success (cost r parallel : Nat) (layout : DeriveParameters)
    (wordFits : cost < 2^64) (success : sourceParametersNew cost r parallel = .ok layout) :
    ParametersAccepted cost r parallel ∧ layout = parameterLayout cost r parallel := by
  rw [sourceParametersNew_ordered] at success
  unfold parametersOrdered at success
  dsimp only at success
  split at success
  · contradiction
  rename_i costPositive
  split at success
  · rename_i costPower
    split at success
    · contradiction
    rename_i rPositive
    split at success
    · contradiction
    rename_i parallelPositive
    split at success
    · contradiction
    rename_i bound
    split at success
    · split at success
      · split at success
        · contradiction
        rename_i input
        split at success
        · split at success
          · split at success
            · contradiction
            rename_i workspace
            injection success with equal
            obtain ⟨exponent, power⟩ := costPower
            have exponentNonzero : exponent ≠ 0 := by
              intro zero
              simp [zero, power] at costPositive
            have exponentFits : exponent < 64 := by
              rw [power] at wordFits
              exact (Nat.pow_lt_pow_iff_right Nat.one_lt_two).mp wordFits
            have admissible : exponent < 16*r := by
              rw [power, ctz_power exponent exponentFits] at bound
              have below := Nat.lt_of_not_ge bound
              exact Nat.lt_of_lt_of_le below (by simpa [Nat.mul_comm] using Nat.min_le_left (r * 16) (2^64-1))
            exact ⟨⟨by omega, by omega, ⟨exponent-1, by
              have predecessor : exponent-1+1 = exponent := by omega
              rw [predecessor]
              exact ⟨power, exponentFits, admissible⟩⟩, by omega, by omega⟩, equal.symm⟩
          · contradiction
        · contradiction
      · contradiction
    · contradiction
  · contradiction

/-- The mathematical bounds are sufficient as well as necessary. A representable
final workspace bounds all intermediate nonnegative products and sums. -/
theorem sourceParametersNew_complete (cost r parallel : Nat) (valid : ParametersAccepted cost r parallel) :
    sourceParametersNew cost r parallel = .ok (parameterLayout cost r parallel) := by
  obtain ⟨rPositive, parallelPositive, ⟨exponent, power, exponentFits, admissible⟩, input, workspace⟩ := valid
  have costPositive : ¬cost ≤ 1 := by
    rw [power]
    exact Nat.not_le.mpr (Nat.one_lt_pow (by omega) Nat.one_lt_two)
  have powerOfTwo : cost.isPowerOfTwo := ⟨exponent+1, power⟩
  have bound : ¬(BitVec.ofNat 64 cost).ctz.toNat ≥ min (r * 16) (2^64 - 1) := by
    rw [power, ctz_power _ exponentFits]
    apply Nat.not_le.mpr
    have within : exponent+1 < r*16 := by simpa [Nat.mul_comm] using admissible
    omega
  have total : (parameterLayout cost r parallel).workspaceBytes =
      (parameterLayout cost r parallel).inputBytes + (parameterLayout cost r parallel).tableBytes +
        (parameterLayout cost r parallel).stride := rfl
  have strideFits : (parameterLayout cost r parallel).stride < 2^64 := by omega
  have inputFits : (parameterLayout cost r parallel).inputBytes < 2^64 := by omega
  have tableFits : (parameterLayout cost r parallel).tableBytes < 2^64 := by omega
  have sumsFit : (parameterLayout cost r parallel).inputBytes + (parameterLayout cost r parallel).tableBytes < 2^64 ∧
      (parameterLayout cost r parallel).workspaceBytes < 2^64 := by omega
  have rNonzero : ¬r = 0 := by omega
  have parallelNonzero : ¬parallel = 0 := by omega
  rw [sourceParametersNew_ordered]
  simp only [parametersOrdered, costPositive, if_false, powerOfTwo, if_true, rNonzero, parallelNonzero,
    bound, strideFits, inputFits, Nat.not_lt.mpr input, tableFits, sumsFit.1, sumsFit.2, true_and,
    Nat.not_lt.mpr workspace]

/-- Once the profile and first two products pass, the PBKDF2 limit takes
priority over the table and final workspace checks. -/
theorem sourceParametersNew_rejects_input_before_table (cost r parallel : Nat)
    (costPositive : 1 < cost) (power : cost.isPowerOfTwo) (rPositive : 0 < r) (parallelPositive : 0 < parallel)
    (admissible : (BitVec.ofNat 64 cost).ctz.toNat < min (r*16) (2^64-1))
    (strideFits : (parameterLayout cost r parallel).stride < 2^64)
    (inputFits : (parameterLayout cost r parallel).inputBytes < 2^64)
    (inputLarge : (2^32-1)*32 < (parameterLayout cost r parallel).inputBytes) :
    sourceParametersNew cost r parallel = .error .invalidParameters := by
  have rNonzero : ¬r = 0 := by omega
  have parallelNonzero : ¬parallel = 0 := by omega
  rw [sourceParametersNew_ordered]
  simp only [parametersOrdered, Nat.not_le.mpr costPositive, if_false, power, if_true, rNonzero, parallelNonzero,
    Nat.not_le.mpr admissible, strideFits, inputFits, inputLarge]

theorem sourceDeriveFromParameters_refines (provider rfcPbkdf2 : Pbkdf2) (cost r parallel : Nat)
    (layout : DeriveParameters) (password salt output workspace : Bytes) (wordFits : cost < 2^64)
    (made : sourceParametersNew cost r parallel = .ok layout)
    (workspaceFits : layout.workspaceBytes ≤ workspace.length)
    (outputPositive : 0 < output.length) (outputFits : output.length ≤ (2^32 - 1) * 32)
    (providerLength : (provider password salt 1 layout.inputBytes).length = layout.inputBytes)
    (pbkdf2Contract : ∀ salt length, provider password salt 1 length = rfcPbkdf2 password salt 1 length) :
    sourceDerive provider layout password salt output workspace =
      .ok (deriveWith rfcPbkdf2 (fun lane => rfcRomix (byteOps rfcSalsaBytes r) lane cost)
        password salt r parallel output.length) := by
  obtain ⟨⟨positive, _, ⟨exponent, power, exponentFits, _⟩, _, _⟩, equal⟩ :=
    sourceParametersNew_success cost r parallel layout wordFits made
  subst layout
  rw [power]
  exact sourceDerive_refines provider rfcPbkdf2 _ password salt output workspace r parallel exponent
    positive (by omega) rfl rfl rfl rfl rfl
    (by rwa [← power]) outputPositive outputFits (by rwa [← power]) pbkdf2Contract

#print axioms sourceParametersNew_ordered
#print axioms sourceParametersNew_success
#print axioms sourceParametersNew_complete
#print axioms sourceParametersNew_rejects_input_before_table
#print axioms sourceDeriveFromParameters_refines

end Abc.Refine.Scrypt.Source
