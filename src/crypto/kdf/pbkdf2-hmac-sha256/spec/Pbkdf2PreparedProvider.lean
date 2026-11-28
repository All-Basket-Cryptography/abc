import Pbkdf2HmacContract
import HmacRefinement
import HmacForkLlbc

namespace Abc.Refine.Pbkdf2.Prepared

open Aeneas Aeneas.Std
open Abc.Spec.Sha256 (Message byteLengthAllowed)
open Abc.Spec.HmacSha256 (messageAllowed normalizeKey tag)
open Abc.HmacSha256.Extracted (HmacSha256)
open Abc.Refine.HmacSha256.Implementation (Represents new_refines update_refines finalize_refines)
open Abc.Refine.Sha256.Implementation (bytesView)
open Abc.Extracted.Pbkdf2 (HmacOps)

private def toSlice (input : Message) (fits : input.length ≤ Usize.max) : Slice U8 :=
  Slice.from (input.map (fun byte => ⟨byte⟩)) (by simpa using fits)

private theorem slice_bytes (input : Message) (fits : input.length ≤ Usize.max) :
    bytesView (toSlice input fits).val = input := by
  simp [toSlice, bytesView, List.map_map, Function.comp_def]

private theorem length_fits (platform64 : System.Platform.numBits = 64) {length : Nat}
    (h : byteLengthAllowed length) : length ≤ Usize.max := by
  simp only [Usize.max, Usize.numBits, UScalarTy.Usize_numBits_eq, platform64]
  unfold byteLengthAllowed at h
  omega

def sourceFork (state : HmacSha256) : HmacSha256 :=
  let fields := Abc.Extracted.HmacPrepared.forkFields state.inner state.outer
  ⟨fields.1, fields.2⟩

theorem sourceFork_eq (state : HmacSha256) : sourceFork state = state := by
  cases state
  rfl

private noncomputable def projectResult (call : Result α)
    (convert : α → Except ε β) (fallback : ε) : Except ε β := by
  classical
  exact if observed : ∃ value, call = .ok value then convert (Classical.choose observed)
    else .error fallback

private theorem projectResult_ok (value : α) (convert : α → Except ε β) (fallback : ε) :
    projectResult (.ok value) convert fallback = convert value := by
  classical
  have existsValue : ∃ payload, Result.ok value = .ok payload := ⟨value, rfl⟩
  rw [projectResult, dif_pos existsValue]
  exact congrArg convert (Result.ok_injective (Classical.choose_spec existsValue)).symm

/-- Total wrappers of the generated Rust operations. The checked contract
    excludes slice conversion failures and outer Aeneas errors at each legal call. -/
noncomputable def sourceOps : HmacOps HmacSha256 where
  new input :=
    if fits : input.length ≤ Usize.max then
      projectResult (HmacSha256.new (toSlice input fits))
        (fun | .Ok state => .ok state | .Err _ => .error .keyTooLong) .keyTooLong
    else .error .keyTooLong
  fork := sourceFork
  update state input :=
    if fits : input.length ≤ Usize.max then
      projectResult (HmacSha256.update state (toSlice input fits))
        (fun | (.Ok (), next) => .ok next | (.Err _, _) => .error .messageTooLong) .messageTooLong
    else .error .messageTooLong
  finish state := projectResult (HmacSha256.finalize state)
    (fun | .Ok result => .ok (bytesView result.val) | .Err _ => .error .messageTooLong) .messageTooLong

private def sourceRep (state : HmacSha256) (key message : Message) : Prop :=
  byteLengthAllowed key.length ∧ messageAllowed message.length ∧
    ∃ keyBlock, normalizeKey key = some keyBlock ∧ Represents state keyBlock message

noncomputable def sourceOps_contract (platform64 : System.Platform.numBits = 64) : HmacContract sourceOps where
  Rep := sourceRep
  new_refines password valid := by
    have fits := length_fits platform64 valid
    have legal : byteLengthAllowed (bytesView (toSlice password fits).val).length := by
      rwa [slice_bytes]
    obtain ⟨state, keyBlock, created, normalized, rep⟩ :=
      new_refines (toSlice password fits) legal
    rw [slice_bytes] at normalized
    refine ⟨state, ?_, valid, by decide, keyBlock, normalized, rep⟩
    simp only [sourceOps, dif_pos fits, created, projectResult_ok]
  fork_refines rep := by
    simpa only [sourceOps, sourceFork_eq] using rep
  update_refines {state key message} input rep legal := by
    obtain ⟨keyFits, _, keyBlock, normalized, represented⟩ := rep
    have valid : byteLengthAllowed input.length := by
      unfold messageAllowed byteLengthAllowed at legal
      unfold byteLengthAllowed
      omega
    have fits := length_fits platform64 valid
    obtain ⟨⟨result, next⟩, updated, correct⟩ := WP.spec_imp_exists
      (update_refines state keyBlock message (toSlice input fits) represented)
    simp only [slice_bytes, if_pos legal] at correct
    obtain ⟨rfl, nextRep⟩ := correct
    refine ⟨next, ?_, keyFits, ?_, keyBlock, normalized, nextRep⟩
    · simp only [sourceOps, dif_pos fits, updated, projectResult_ok]
    · simpa only [List.length_append] using legal
  finish_refines rep := by
    obtain ⟨keyFits, messageFits, keyBlock, normalized, represented⟩ := rep
    obtain ⟨result, finished, correct⟩ := finalize_refines _ _ _ _ normalized represented
    rw [Abc.Spec.HmacSha256.authenticate_eq_ok keyFits messageFits] at correct
    simpa only [sourceOps, finished, projectResult_ok] using correct.symm

#print axioms sourceFork_eq
#print axioms sourceOps_contract

end Abc.Refine.Pbkdf2.Prepared
