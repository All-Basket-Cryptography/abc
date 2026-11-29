import ChaCha20Poly1305Rfc
import Poly1305Incremental
import ChaCha20Poly1305ProviderBytes

namespace Abc.Refine.ChaCha20Poly1305.PolyProvider

open Aeneas Aeneas.Std
open Abc.Poly1305.Extracted (Poly1305)
open Abc.Refine.Poly1305.Incremental
open Abc.Refine.Poly1305.Stream (authenticateInteger blocks blockStep commitTail)
open Abc.Refine.Poly1305.Bytes (blockValue)
open Abc.Spec.ChaCha20Poly1305.Rfc

open Abc.Refine.ChaCha20Poly1305.ProviderBytes

private theorem decode_fromRust (bytes : List U8) :
    decodeLittleEndian (fromRust bytes) = Abc.Foundation.decodeLittleEndian (bytes.map U8.bv) := by
  induction bytes with
  | nil => rfl
  | cons byte tail ih =>
    change byte.bv.toNat + 256 * decodeLittleEndian (fromRust tail) =
      Abc.Foundation.decodeLittleEndian (byte.bv :: tail.map U8.bv)
    rw [ih]
    simp only [Abc.Foundation.decodeLittleEndian, Abc.Foundation.decodeBigEndian, List.reverse_cons,
      List.foldl_append, List.foldl_cons, List.foldl_nil, Nat.add_comm]

private theorem decode_injective (left right : List UInt8) (sameLength : left.length = right.length)
    (encoded : decodeLittleEndian left = decodeLittleEndian right) : left = right := by
  induction left generalizing right with
  | nil => exact (List.length_eq_zero_iff.mp sameLength.symm).symm
  | cons byte left ih =>
    cases right with
    | nil => simp at sameLength
    | cons other right =>
      have byteRange := byte.toNat_lt
      have otherRange := other.toNat_lt
      simp only [decodeLittleEndian] at encoded
      have bytes : byte.toNat = other.toNat := by omega
      have tail : decodeLittleEndian left = decodeLittleEndian right := by omega
      rw [UInt8.toNat_inj.mp bytes, ih right (by simpa only [List.length_cons, Nat.add_right_cancel_iff] using sameLength) tail]

private theorem blockStep_eq (r h : Nat) (bytes : List U8) :
    blockStep r h bytes = polyStep r h (fromRust bytes) := by
  rw [blockStep, polyStep, decode_fromRust]
  simp only [fromRust, List.length_map]
  rfl

private theorem polyAbsorb_eq (r h : Nat) (bytes : List U8) :
    polyAbsorb r h (fromRust bytes) = commitTail r (blocks r h bytes).1 (blocks r h bytes).2 := by
  rw [blocks.eq_def]
  by_cases short : bytes.length < 16
  · rw [if_pos short, commitTail, polyAbsorb.eq_def]
    cases bytes with
    | nil => rfl
    | cons byte rest =>
      have all : (fromRust (byte :: rest)).take 16 = fromRust (byte :: rest) :=
        List.take_of_length_le (by simpa [fromRust] using Nat.le_of_lt short)
      have done : (fromRust (byte :: rest)).drop 16 = [] :=
        List.drop_eq_nil_of_le (by simpa [fromRust] using Nat.le_of_lt short)
      have empty (n : Nat) : polyAbsorb r n [] = n := by rw [polyAbsorb.eq_def]; rfl
      simp only [fromRust, List.map_cons, List.isEmpty_cons, Bool.false_eq_true, if_false] at all done ⊢
      rw [all, done, empty]
      exact (blockStep_eq r h (byte :: rest)).symm
  · rw [if_neg short, polyAbsorb.eq_def]
    have nonempty : ¬ (fromRust bytes).isEmpty = true := by
      cases bytes <;> simp_all [fromRust]
    rw [dif_neg nonempty]
    simp only [fromRust, ← List.map_take, ← List.map_drop]
    change polyAbsorb r (polyStep r h (fromRust (bytes.take 16))) (fromRust (bytes.drop 16)) = _
    rw [← blockStep_eq, polyAbsorb_eq]
termination_by bytes.length
decreasing_by simp; omega

private def tagView (tag : Aeneas.Std.Array U8 16#usize) : Tag :=
  ⟨(fromRust tag.val).toArray, by simp [fromRust]⟩

theorem source_tag_matches_rfc (tag : Aeneas.Std.Array U8 16#usize) (key message : List U8)
    (tagged : blockValue tag = authenticateInteger key message) :
    tagView tag = polyTag (fromRust key) (fromRust message) := by
  apply Vector.toList_inj.mp
  apply decode_injective _ _ (by simp)
  have source : decodeLittleEndian (tagView tag).toList = blockValue tag := by
    simp [tagView, blockValue, decode_fromRust]
  have rfc : decodeLittleEndian (polyTag (fromRust key) (fromRust message)).toList =
      authenticateInteger key message := by
    unfold polyTag
    simp only [Vector.toList_mk, decodeLittleEndian_littleEndian]
    rw [polyAbsorb_eq]
    have multiplier : clampedMultiplier (fromRust key) =
        Abc.Refine.Poly1305.Api.clamp ((key.take 16).map U8.bv) := by
      simp only [clampedMultiplier, fromRust, ← List.map_take]
      rw [show List.map (fun byte : U8 => UInt8.ofBitVec byte.bv) (key.take 16) = fromRust (key.take 16) from rfl,
        decode_fromRust]
      rfl
    have padding : decodeLittleEndian ((fromRust key).drop 16) =
        Abc.Foundation.decodeLittleEndian ((key.drop 16).map U8.bv) := by
      simp only [fromRust, ← List.map_drop]
      exact decode_fromRust (key.drop 16)
    rw [multiplier, padding]
    rfl
  exact source.trans (tagged.trans rfc.symm)

private def keyArray (key : List UInt8) (fixed : key.length = 32) : Aeneas.Std.Array U8 32#usize :=
  Aeneas.Std.Array.from (toRust key) (by simpa [toRust] using fixed)

private noncomputable def startActual (key : List UInt8) : Option Poly1305 :=
  if fixed : key.length = 32 then returned (Poly1305.new (keyArray key fixed)) else none

private noncomputable def updateActual (state : Poly1305) (chunk : List UInt8) : Option Poly1305 :=
  if fits : chunk.length ≤ Usize.max then returned (Poly1305.update state (inputSlice chunk fits)) else none

structure State where
  key : List UInt8
  absorbed : List UInt8
  actual : Option Poly1305

/-- A total model for abstract lists. For Rust-representable chunks the operations
    use the extracted state and tag. The mathematical branch extends the model
    to lists that cannot form a Rust slice. -/
noncomputable def sourceMac : MacApi where
  State := State
  start key := ⟨key, [], startActual key⟩
  update state chunk := ⟨state.key, state.absorbed ++ chunk,
    state.actual.bind (fun actual => updateActual actual chunk)⟩
  finish state :=
    match state.actual.bind (fun actual => returned (Poly1305.finalize actual)) with
    | some tag => tagView tag
    | none => polyTag state.key state.absorbed

private def representsState (state : State) (key absorbed : List UInt8) : Prop :=
  state.key = key ∧ state.absorbed = absorbed ∧
    ∀ actual, state.actual = some actual → Represents actual (toRust key) (toRust absorbed)

theorem source_start_runs (key : List UInt8) (fixed : key.length = 32) :
    ∃ state, (sourceMac.start key).actual = some state ∧ Represents state (toRust key) [] := by
  obtain ⟨state, finished, rep⟩ := WP.spec_imp_exists (source_start_represents (keyArray key fixed))
  refine ⟨state, ?_, ?_⟩
  · simp only [sourceMac, startActual, dif_pos fixed, finished, returned_ok]
  · simpa [keyArray] using rep

theorem source_update_runs (state : State) (key absorbed chunk : List UInt8) (actual : Poly1305)
    (existing : state.actual = some actual) (represented : Represents actual (toRust key) (toRust absorbed))
    (fits : chunk.length ≤ Usize.max) :
    ∃ next, (sourceMac.update state chunk).actual = some next ∧
      Represents next (toRust key) (toRust (absorbed ++ chunk)) := by
  obtain ⟨next, finished, rep⟩ := WP.spec_imp_exists
    (source_update_represents actual (toRust key) (toRust absorbed) (inputSlice chunk fits) represented)
  refine ⟨next, ?_, ?_⟩
  · simp only [sourceMac, existing, Option.bind_some, updateActual, dif_pos fits, finished, returned_ok]
  · simpa [inputSlice, toRust] using rep

private theorem traceRuns (key absorbed : List UInt8) (chunks : List (List UInt8))
    (state : State) (actual : Poly1305) (existing : state.actual = some actual)
    (represented : Represents actual (toRust key) (toRust absorbed))
    (fits : ∀ chunk ∈ chunks, chunk.length ≤ Usize.max) :
    ∃ next, (chunks.foldl sourceMac.update state).actual = some next ∧
      Represents next (toRust key) (toRust (absorbed ++ chunks.flatten)) := by
  induction chunks generalizing absorbed state actual with
  | nil => exact ⟨actual, existing, by simpa using represented⟩
  | cons chunk chunks ih =>
    obtain ⟨next, observed, rep⟩ := source_update_runs state key absorbed chunk actual existing represented
      (fits chunk (by simp))
    obtain ⟨last, stages, result⟩ := ih (absorbed ++ chunk) _ next observed rep
      (fun rest entry => fits rest (List.mem_cons_of_mem _ entry))
    exact ⟨last, stages, by simpa only [List.flatten_cons, List.append_assoc] using result⟩

/-- Every Rust-representable chunk uses the actual extracted incremental
    provider, and its final tag agrees byte-for-byte with RFC 8439. -/
theorem source_mac_trace_runs (key : List UInt8) (chunks : List (List UInt8))
    (fixed : key.length = 32) (fits : ∀ chunk ∈ chunks, chunk.length ≤ Usize.max) :
    ∃ state tag,
      (chunks.foldl sourceMac.update (sourceMac.start key)).actual = some state ∧
      Poly1305.finalize state = .ok tag ∧ tagView tag = polyTag key chunks.flatten := by
  obtain ⟨initial, started, rep⟩ := source_start_runs key fixed
  obtain ⟨state, updated, processed⟩ := traceRuns key [] chunks _ initial started rep fits
  simp only [List.nil_append] at processed
  obtain ⟨tag, finished, value⟩ := WP.spec_imp_exists (source_finish_represents state _ _ processed)
  refine ⟨state, tag, updated, finished, ?_⟩
  simpa only [fromRust_toRust] using source_tag_matches_rfc tag _ _ value

noncomputable def sourceMac_refines : sourceMac.Refines where
  represents := representsState
  start_sound key fixed := by
    obtain ⟨state, found, represented⟩ := source_start_runs key fixed
    refine ⟨rfl, rfl, ?_⟩
    intro actual exactState
    rw [found] at exactState
    cases exactState
    exact represented
  update_sound state key absorbed chunk represented := by
    obtain ⟨sameKey, sameAbsorbed, valid⟩ := represented
    refine ⟨sameKey, congrArg (· ++ chunk) sameAbsorbed, ?_⟩
    intro new observed
    cases original : state.actual with
    | none => simp [sourceMac, original] at observed
    | some old =>
      by_cases fits : chunk.length ≤ Usize.max
      · obtain ⟨next, found, represented⟩ :=
          source_update_runs state key absorbed chunk old original (valid old original) fits
        rw [found] at observed
        cases observed
        exact represented
      · simp [sourceMac, original, updateActual, fits] at observed
  finish_sound state key absorbed represented := by
    obtain ⟨sameKey, sameAbsorbed, valid⟩ := represented
    cases found : state.actual with
    | none => simp [sourceMac, found, sameKey, sameAbsorbed]
    | some actual =>
      obtain ⟨tag, finished, value⟩ := WP.spec_imp_exists (source_finish_represents actual _ _ (valid actual found))
      simp only [sourceMac, found, Option.bind_some, finished, returned_ok]
      simpa only [fromRust_toRust] using source_tag_matches_rfc tag _ _ value

#print axioms source_tag_matches_rfc
#print axioms source_start_runs
#print axioms source_update_runs
#print axioms source_mac_trace_runs
#print axioms sourceMac_refines

end Abc.Refine.ChaCha20Poly1305.PolyProvider
