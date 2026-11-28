import Pbkdf2Llbc

namespace Abc.Refine.Pbkdf2

open Abc
open Abc.Spec.Sha256 (Message byteLengthAllowed)
open Abc.Spec.HmacSha256 (messageAllowed tag tag_length)
open Abc.Extracted.Pbkdf2 (HmacOps)

private theorem password_allowed {password : Message}
    (bound : password.length ≤ Spec.Pbkdf2.maximumPassword) :
    byteLengthAllowed password.length := by
  unfold Spec.Pbkdf2.maximumPassword at bound
  unfold byteLengthAllowed
  omega

private theorem index_length (index : Nat) :
    (Spec.Pbkdf2.indexBytes index).length = 4 := by
  simp [Spec.Pbkdf2.indexBytes, Abc.Foundation.bytesBigEndian]

private theorem first_message_allowed {salt : Message} (index : Nat)
    (bound : salt.length ≤ Spec.Pbkdf2.maximumSalt) :
    messageAllowed (salt ++ Spec.Pbkdf2.indexBytes index).length := by
  unfold Spec.Pbkdf2.maximumSalt Spec.Pbkdf2.maximumPassword at bound
  simp only [List.length_append, index_length, messageAllowed, byteLengthAllowed]
  omega

private theorem one_tag_allowed {input : Message}
    (length : input.length = Spec.Pbkdf2.hashLength) : messageAllowed input.length := by
  rw [length]
  decide

private theorem finishAfter_refines {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    {state : State} {password prior : Message} (chunks : List Message)
    (represented : contract.Rep state password prior)
    (allowed : messageAllowed (prior.length + chunks.flatten.length)) :
    Extracted.Pbkdf2.finishAfter ops state chunks = .ok (tag password (prior ++ chunks.flatten)) := by
  induction chunks generalizing state prior with
  | nil => simpa [Extracted.Pbkdf2.finishAfter] using contract.finish_refines represented
  | cons input rest ih =>
    have inputFits : messageAllowed (prior.length + input.length) := by
      simp only [List.flatten_cons, List.length_append, messageAllowed, byteLengthAllowed] at allowed ⊢
      omega
    have restFits : messageAllowed ((prior ++ input).length + rest.flatten.length) := by
      simpa only [List.flatten_cons, List.length_append, Nat.add_assoc] using allowed
    obtain ⟨next, updated, nextRep⟩ := contract.update_refines input represented inputFits
    have finish := ih nextRep restFits
    simp only [Extracted.Pbkdf2.finishAfter, updated,
      List.flatten_cons, ← List.append_assoc]
    exact finish

theorem source_prf_refines {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    {state : State} {password : Message} (chunks : List Message)
    (represented : contract.Rep state password [])
    (allowed : messageAllowed chunks.flatten.length) :
    Extracted.Pbkdf2.prf ops state chunks = .ok (tag password chunks.flatten) := by
  have finish := finishAfter_refines contract chunks (contract.fork_refines represented)
    (by simpa only [List.length_nil, Nat.zero_add] using allowed)
  simp only [Extracted.Pbkdf2.prf, finish, List.nil_append]
  rfl

theorem source_rounds_refine {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    {state : State} {password : Message} (represented : contract.Rep state password [])
    (keyFits : byteLengthAllowed password.length) (count : Nat) (previous accumulator : Message)
    (previousWidth : previous.length = Spec.Pbkdf2.hashLength) :
    Extracted.Pbkdf2.rounds ops state count previous accumulator =
      .ok (Spec.Pbkdf2.iterate (tag password) count previous accumulator) := by
  induction count generalizing previous accumulator with
  | zero => rfl
  | succ count ih =>
    have allowed := one_tag_allowed previousWidth
    have prf := source_prf_refines contract [previous] represented
      (by simpa only [List.flatten_cons, List.flatten_nil, List.append_nil] using allowed)
    have nextWidth : (tag password previous).length = Spec.Pbkdf2.hashLength := tag_length keyFits allowed
    simp only [Extracted.Pbkdf2.rounds, prf, List.flatten_cons, List.flatten_nil,
      List.append_nil, Spec.Pbkdf2.iterate]
    exact ih (tag password previous) (Spec.Pbkdf2.xor accumulator (tag password previous)) nextWidth

theorem source_validate_refines (password salt output : Nat) :
    Extracted.Pbkdf2.validate password salt output = Spec.Pbkdf2.validate password salt output := by
  unfold Extracted.Pbkdf2.validate Spec.Pbkdf2.validate
  change (if password > 2305843009213693951 then _
    else if salt > 2305843009213693883 then _ else if output = 0 then _
    else if output > 137438953440 then _ else _) =
    (if password > 2305843009213693951 then _
    else if salt > 2305843009213693883 then _ else if output = 0 ∨ output > 137438953440 then _ else _)
  by_cases empty : output = 0 <;> simp only [empty, true_or, false_or, if_true, if_false]

theorem source_index_refines (index : Nat) :
    Extracted.Pbkdf2.indexBytes index = Spec.Pbkdf2.indexBytes index := rfl

theorem source_u32_index_exact (length offset : Nat) (valid : length ≤ Spec.Pbkdf2.maximumOutput)
    (within : offset < Spec.Pbkdf2.blockCount length) :
    (BitVec.ofNat 32 offset + (1 : BitVec 32)).toNat = offset + 1 := by
  have indexFits := Spec.Pbkdf2.index_bound length offset valid within
  change offset + 1 ≤ 4294967295 at indexFits
  simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
  change (offset % 4294967296 + 1) % 4294967296 = offset + 1
  rw [Nat.mod_eq_of_lt (by omega : offset < 4294967296), Nat.mod_eq_of_lt (by omega)]

theorem source_block_refines {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    {state : State} {password salt : Message} (represented : contract.Rep state password [])
    (keyValid : password.length ≤ Spec.Pbkdf2.maximumPassword)
    (saltValid : salt.length ≤ Spec.Pbkdf2.maximumSalt) (rounds index : Nat) :
    Extracted.Pbkdf2.deriveBlock ops state salt rounds index =
      .ok (Spec.Pbkdf2.block password salt rounds index) := by
  have keyFits := password_allowed keyValid
  have firstFits := first_message_allowed index saltValid
  have first := source_prf_refines contract [salt, Spec.Pbkdf2.indexBytes index] represented
    (by simpa only [List.flatten_cons, List.flatten_nil, List.append_nil] using firstFits)
  have firstWidth : (tag password (salt ++ Spec.Pbkdf2.indexBytes index)).length = Spec.Pbkdf2.hashLength :=
    tag_length keyFits firstFits
  rw [Extracted.Pbkdf2.deriveBlock, source_index_refines, first, ← Spec.Pbkdf2.block_model_eq]
  exact source_rounds_refine contract represented keyFits rounds _ _ firstWidth

private theorem source_writeBlocks_refines (makeBlock : Nat → Except Spec.Pbkdf2.Error Message)
    (block : Nat → Message) (count index : Nat) (output : Message)
    (enough : output.length ≤ count * 32)
    (accepted : ∀ i, index ≤ i → i < index + count →
      makeBlock i = .ok (block i) ∧ (block i).length = 32) :
    Extracted.Pbkdf2.writeBlocks makeBlock count index output =
      (.ok (), Spec.Pbkdf2.writeBlocks block count index output.length) := by
  induction count generalizing index output with
  | zero =>
    have empty : output = [] := List.length_eq_zero_iff.mp (by omega)
    subst output
    rfl
  | succ count ih =>
    obtain ⟨success, blockWidth⟩ := accepted index (by omega) (by omega)
    let width := min 32 output.length
    let remaining := output.drop width
    have remainingLength : remaining.length = output.length - 32 := by
      simp only [remaining, List.length_drop, width]
      omega
    have copiedPrefix : (block index).take width = (block index).take output.length := by
      change (block index).take (min 32 output.length) = _
      by_cases fits : output.length ≤ 32
      · rw [Nat.min_eq_right fits]
      · rw [Nat.min_eq_left (by omega), List.take_of_length_le (by omega), List.take_of_length_le (by omega)]
    have rest := ih (index + 1) remaining (by rw [remainingLength]; omega)
      (fun i lower upper => accepted i (by omega) (by omega))
    simp only [Extracted.Pbkdf2.writeBlocks, success, Spec.Pbkdf2.writeBlocks, blockWidth]
    change ((Extracted.Pbkdf2.writeBlocks makeBlock count (index + 1) remaining).1,
      (block index).take width ++ (Extracted.Pbkdf2.writeBlocks makeBlock count (index + 1) remaining).2) = _
    rw [rest, remainingLength, copiedPrefix]

theorem source_derive_success {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    (password salt output : Message) (additionalRounds : Nat)
    (accepted : Spec.Pbkdf2.Accepted password.length salt.length output.length) :
    Extracted.Pbkdf2.derive ops password salt additionalRounds output =
      (.ok (), Spec.Pbkdf2.material password salt additionalRounds output.length) := by
  obtain ⟨prepared, initialized, represented⟩ := contract.new_refines password (password_allowed accepted.1)
  have validation := (Spec.Pbkdf2.valid_iff _ _ _).mpr accepted
  rw [Extracted.Pbkdf2.derive, source_validate_refines, validation, initialized]
  let makeBlock := fun index =>
    Extracted.Pbkdf2.deriveBlock ops prepared salt additionalRounds ((BitVec.ofNat 32 (index - 1) + 1).toNat)
  change Extracted.Pbkdf2.writeBlocks makeBlock (Spec.Pbkdf2.blockCount output.length) 1 output = _
  have enough : output.length ≤ Spec.Pbkdf2.blockCount output.length * 32 := by
    change output.length ≤ (output.length + 31) / 32 * 32
    omega
  have blockCorrect (i : Nat) (positive : 1 ≤ i) (within : i < 1 + Spec.Pbkdf2.blockCount output.length) :
      makeBlock i = .ok (Spec.Pbkdf2.block password salt additionalRounds i) ∧
      (Spec.Pbkdf2.block password salt additionalRounds i).length = 32 := by
    have cast := source_u32_index_exact output.length (i - 1) accepted.2.2.2 (by omega)
    rw [show i - 1 + 1 = i by omega] at cast
    refine ⟨?_, Spec.Pbkdf2.block_length additionalRounds i accepted.1 accepted.2.1⟩
    simp only [makeBlock, cast, source_block_refines contract represented accepted.1 accepted.2.1]
  have written := source_writeBlocks_refines makeBlock
    (Spec.Pbkdf2.block password salt additionalRounds) (Spec.Pbkdf2.blockCount output.length) 1 output enough blockCorrect
  rw [written, Spec.Pbkdf2.write_blocks_eq_take, List.range'_eq_map_range, List.flatMap_map]
  simp only [Spec.Pbkdf2.material, Nat.add_comm]

theorem source_derive_rejects {State : Type} (ops : HmacOps State)
    (password salt output : Message) (additionalRounds : Nat) {reason : Spec.Pbkdf2.Error}
    (rejected : Spec.Pbkdf2.validate password.length salt.length output.length = some reason) :
    Extracted.Pbkdf2.derive ops password salt additionalRounds output = (.error reason, output) := by
  simp only [Extracted.Pbkdf2.derive, source_validate_refines, rejected]

theorem source_derive_refines {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    (password salt output : Message) (additionalRounds : Nat) :
    Extracted.Pbkdf2.derive ops password salt additionalRounds output =
      Spec.Pbkdf2.deriveModel password salt additionalRounds output := by
  cases validation : Spec.Pbkdf2.validate password.length salt.length output.length with
  | none =>
    have accepted := (Spec.Pbkdf2.valid_iff _ _ _).mp validation
    rw [source_derive_success contract _ _ _ _ accepted, (Spec.Pbkdf2.derive_model_success _ _ _ _ accepted).1]
  | some reason =>
    rw [source_derive_rejects ops _ _ _ _ validation]
    simp only [Spec.Pbkdf2.deriveModel, validation]

/-- RFC 7914 calls PBKDF2 with the iteration count fixed to one. -/
theorem source_one_iteration {State : Type} {ops : HmacOps State} (contract : HmacContract ops)
    (password salt output : Message)
    (accepted : Spec.Pbkdf2.Accepted password.length salt.length output.length) :
    Extracted.Pbkdf2.derive ops password salt 0 output =
      (.ok (), Spec.Pbkdf2.material password salt 0 output.length) ∧
    (Extracted.Pbkdf2.derive ops password salt 0 output).2.length = output.length := by
  have success := source_derive_success contract password salt output 0 accepted
  exact ⟨success, by rw [success]; exact Spec.Pbkdf2.material_length 0 _ accepted.1 accepted.2.1⟩

#print axioms source_validate_refines
#print axioms source_index_refines
#print axioms source_u32_index_exact
#print axioms source_prf_refines
#print axioms source_rounds_refine
#print axioms source_block_refines
#print axioms source_derive_success
#print axioms source_derive_rejects
#print axioms source_derive_refines
#print axioms source_one_iteration

end Abc.Refine.Pbkdf2
