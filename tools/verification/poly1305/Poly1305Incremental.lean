import Poly1305StreamRefinement

namespace Abc.Refine.Poly1305.Incremental

open Aeneas Aeneas.Std
open Abc.Poly1305.Extracted (Poly1305)
open Abc.Refine.Poly1305.Api (Ready clamp source_new_refines source_finalize_refines)
open Abc.Refine.Poly1305.Bytes (blockValue)
open Abc.Refine.Poly1305.Stream
open Abc.Foundation (decodeLittleEndian)

structure Represents (state : Poly1305) (key absorbed : List U8) : Prop where
  ready : Ready state
  multiplier : stateMultiplier state = clamp ((key.take 16).map U8.bv)
  pad : state.pad.val = decodeLittleEndian ((key.drop 16).map U8.bv)
  processed : (stateField state, pendingBytes state) = blocks (stateMultiplier state) 0 absorbed

theorem source_start_represents (key : Aeneas.Std.Array U8 32#usize) :
    Poly1305.new key ⦃ state => Represents state key.val [] ⦄ := by
  refine WP.spec_mono (source_new_refines key) ?_
  intro state success
  obtain ⟨ready, multiplier, pad, emptyField, emptyCount, _⟩ := success
  refine ⟨ready, multiplier, pad, ?_⟩
  simp [stateField, emptyField, pendingBytes, emptyCount, blocks]

theorem source_update_represents (state : Poly1305) (key absorbed : List U8) (input : Slice U8)
    (rep : Represents state key absorbed) :
    Poly1305.update state input ⦃ next => Represents next key (absorbed ++ input.val) ⦄ := by
  refine WP.spec_mono (source_update_refines state input rep.ready) ?_
  intro next success
  obtain ⟨ready, sameR, _, samePad, processed⟩ := success
  have sameMultiplier : stateMultiplier next = stateMultiplier state := by simp [stateMultiplier, sameR]
  refine ⟨ready, sameMultiplier.trans rep.multiplier, ?_, ?_⟩
  · rw [samePad]
    exact rep.pad
  · rw [processed, sameMultiplier, blocks_append _ 0 absorbed input.val, ← rep.processed]

theorem source_finish_represents (state : Poly1305) (key absorbed : List U8)
    (rep : Represents state key absorbed) :
    Poly1305.finalize state ⦃ tag => blockValue tag = authenticateInteger key absorbed ⦄ := by
  refine WP.spec_mono (source_finalize_refines state rep.ready) ?_
  intro tag success
  rw [success, final_residue_eq state rep.ready, rep.pad]
  have accum := congrArg Prod.fst rep.processed
  have pending := congrArg Prod.snd rep.processed
  simp only at accum pending
  rw [authenticateInteger, accum, pending, rep.multiplier]

#print axioms source_start_represents
#print axioms source_update_represents
#print axioms source_finish_represents

end Abc.Refine.Poly1305.Incremental
