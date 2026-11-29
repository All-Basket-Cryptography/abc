import ChaCha20SourceRefinement
import ChaCha20Poly1305Rfc
import ChaCha20Poly1305ProviderBytes

namespace Abc.Refine.ChaCha20Poly1305.StreamProvider

open Aeneas Aeneas.Std
open Abc.Refine.ChaCha20 (byteView source_apply_keystream_accepts source_apply_keystream_rejects)
open Abc.Spec.ChaCha20 (admissible blockBytes blockCount counterDomain)
open Abc.Spec.ChaCha20Poly1305.Rfc
open Abc.Refine.ChaCha20Poly1305.ProviderBytes

private def rustArray (size : Usize) (bytes : Vector UInt8 size.val) : Aeneas.Std.Array U8 size :=
  Aeneas.Std.Array.from (toRust bytes.toList) (by simp [toRust])

private def nativeCounter (counter : Nat) : U32 := ⟨BitVec.ofNat 32 counter⟩

private theorem nativeCounter_value (counter : Nat) (fits : counter < 2^32) :
    (nativeCounter counter).val = counter := Nat.mod_eq_of_lt fits

/-- The RFC block function on the same typed key and nonce passed to Rust. -/
def sourceBlock : BlockFunction := fun key nonce counter =>
  Vector.ofFn fun i => UInt8.ofBitVec
    (blockBytes (byteView (rustArray 32#usize key)) (byteView (rustArray 12#usize nonce))
      (BitVec.ofNat 32 counter) i)

/-- Keep the exact extracted result and the caller's resulting mutable slice. -/
def sourceStreamRun (key : Key) (nonce : Nonce) (counter : Nat) (input : List UInt8)
    (fits : input.length ≤ Usize.max) :=
  Abc.ChaCha20.Extracted.apply_keystream (rustArray 32#usize key) (rustArray 12#usize nonce)
    (nativeCounter counter) (inputSlice input fits)

/-- The public AEAD invokes this adapter with counters zero and one. -/
noncomputable def sourceStream : StreamApi where
  apply key nonce counter input :=
    if fits : input.length ≤ Usize.max then
      if counter < 2^32 then
        match returned (sourceStreamRun key nonce counter input fits) with
        | some (.Ok (), output) => some (fromRust output.val)
        | _ => none
      else none
    else none

/-- Both the successful status and every output byte come from the extracted API. -/
theorem sourceStream_applies (key : Key) (nonce : Nonce) (counter : Nat) (input : List UInt8)
    (fits : input.length ≤ Usize.max) (counterFits : counter < 2^32)
    (allowed : admissible counter input.length) :
    sourceStream.apply key nonce counter input = some (xorWithBlocks sourceBlock key nonce counter input) := by
  let slice := inputSlice input fits
  have sliceBytes : slice.val = toRust input := Slice.from_val _ _
  have inputLength : slice.val.length = input.length := by
    rw [sliceBytes]
    exact List.length_map _
  have allowedNative : admissible (nativeCounter counter).val slice.val.length := by
    rwa [inputLength, nativeCounter_value _ counterFits]
  obtain ⟨output, run, status, size, writes⟩ := WP.spec_imp_exists
    (source_apply_keystream_accepts (rustArray 32#usize key) (rustArray 12#usize nonce)
      (nativeCounter counter) slice allowedNative)
  change sourceStreamRun key nonce counter input fits = .ok output at run
  have complete : fromRust output.2.val = xorWithBlocks sourceBlock key nonce counter input := by
    apply List.ext_getElem
    · simp [fromRust, size, inputLength]
    · intro index left right
      have beforeIndex : index < input.length := by simpa using right
      have sliceIndex : index < slice.val.length := by rwa [inputLength]
      have afterIndex : index < output.2.val.length := by simpa [fromRust] using left
      have changed := writes index sliceIndex
      change output.2.val[index]!.bv = slice.val[index]!.bv ^^^
        blockBytes (byteView (rustArray 32#usize key)) (byteView (rustArray 12#usize nonce))
          (BitVec.ofNat 32 ((nativeCounter counter).val + index / 64))
          ⟨index % 64, Nat.mod_lt _ (by decide)⟩ at changed
      rw [getElem!_pos output.2.val index afterIndex, getElem!_pos slice.val index sliceIndex,
        nativeCounter_value _ counterFits] at changed
      have rustIndex : index < (toRust input).length := by simpa only [toRust, List.length_map] using beforeIndex
      have sameByte := congrArg (fun bytes : List U8 => bytes[index]!) sliceBytes
      rw [getElem!_pos slice.val index sliceIndex, getElem!_pos (toRust input) index rustIndex] at sameByte
      have inputByte : slice.val[index].bv = input[index].toBitVec := by
        rw [sameByte]
        change ((input.map (fun byte : UInt8 => (⟨byte.toBitVec⟩ : U8)))[index]).bv = input[index].toBitVec
        rw [List.getElem_map]
      rw [inputByte] at changed
      apply UInt8.toBitVec_inj.mp
      rw [xorWithBlocks_getElem _ _ _ _ _ _ beforeIndex]
      simpa only [fromRust, List.getElem_map, UInt8.toBitVec_ofBitVec, UInt8.toBitVec_xor,
        sourceBlock, Vector.getElem_ofFn] using changed
  rcases output with ⟨result, bytes⟩
  simp only at status complete
  simp only [sourceStream, dif_pos fits, if_pos counterFits, run, returned_ok, status, complete]

/-- Rejected, representable stream calls leave the exact source slice intact. -/
theorem sourceStream_rejects (key : Key) (nonce : Nonce) (counter : Nat) (input : List UInt8)
    (fits : input.length ≤ Usize.max) (counterFits : counter < 2^32)
    (exhausted : ¬ admissible counter input.length) :
    sourceStreamRun key nonce counter input fits = .ok (.Err (), inputSlice input fits) := by
  let slice := inputSlice input fits
  have inputLength : slice.val.length = input.length := by simp [slice, inputSlice, toRust]
  have exhaustedNative : ¬ admissible (nativeCounter counter).val slice.val.length := by
    rwa [inputLength, nativeCounter_value _ counterFits]
  obtain ⟨output, run, unchanged⟩ := WP.spec_imp_exists
    (source_apply_keystream_rejects (rustArray 32#usize key) (rustArray 12#usize nonce)
      (nativeCounter counter) slice exhaustedNative)
  change sourceStreamRun key nonce counter input fits = .ok output at run
  rw [unchanged] at run
  exact run

theorem sourceStream_refines (payloadFits : payloadLimit ≤ Usize.max) : sourceStream.Refines sourceBlock where
  key_sound key nonce := by
    have fixedFits : (List.replicate 32 (0 : UInt8)).length ≤ Usize.max := by
      simp only [List.length_replicate]
      exact Nat.le_trans (by decide : 32 ≤ payloadLimit) payloadFits
    rw [sourceStream_applies key nonce 0 _ fixedFits (by decide), zero32_xorWithBlocks_eq_keyFromBlock]
    simp [admissible, blockCount, counterDomain]
  payload_sound key nonce input admitted := by
    apply sourceStream_applies _ _ _ _ (admitted.trans payloadFits) (by decide)
    unfold admissible blockCount counterDomain
    unfold payloadLimit at admitted
    omega

theorem sourceStream_refines_x64 (platform : System.Platform.numBits = 64) :
    sourceStream.Refines sourceBlock := by
  apply sourceStream_refines
  simp [payloadLimit, Usize.max, Usize.numBits, UScalarTy.numBits, platform]

#print axioms sourceStream_applies
#print axioms sourceStream_rejects
#print axioms sourceStream_refines_x64

end Abc.Refine.ChaCha20Poly1305.StreamProvider
