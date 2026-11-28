import Aeneas

namespace Abc.Refine.ChaCha20Poly1305.ProviderBytes

open Aeneas Aeneas.Std

def fromRust (bytes : List U8) : List UInt8 := bytes.map (fun byte => UInt8.ofBitVec byte.bv)

def toRust (bytes : List UInt8) : List U8 := bytes.map (fun byte => ⟨byte.toBitVec⟩)

theorem fromRust_toRust (bytes : List UInt8) : fromRust (toRust bytes) = bytes := by
  simp [fromRust, toRust, List.map_map, Function.comp_def]

noncomputable def returned (call : Result α) : Option α := by
  classical
  exact if completed : ∃ value, call = .ok value then some (Classical.choose completed) else none

theorem returned_ok (value : α) : returned (.ok value) = some value := by
  classical
  have completed : ∃ output, Result.ok value = .ok output := ⟨value, rfl⟩
  rw [returned, dif_pos completed]
  exact congrArg some (Result.ok_injective (Classical.choose_spec completed)).symm

def inputSlice (chunk : List UInt8) (fits : chunk.length ≤ Usize.max) : Slice U8 :=
  Slice.from (toRust chunk) (by simpa [toRust] using fits)

end Abc.Refine.ChaCha20Poly1305.ProviderBytes
