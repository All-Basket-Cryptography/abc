import Init.Data.List.Lemmas
import Init.Omega

namespace Abc.Spec.Interop.LegacyKeccak

abbrev rate : Nat := 136
abbrev Byte := BitVec 8

-- Byte-oriented pad10*1 with a delimiter containing the first padding bit.
-- At the last byte of the rate block it shares the byte with the final bit.
def trailer (length : Nat) (delimiter : Byte) : List Byte :=
  let residual := length % rate
  if residual = 135 then [delimiter ||| 128]
  else [delimiter] ++ List.replicate (134 - residual) 0 ++ [128]

def frame (input : List Byte) (delimiter : Byte) : List Byte :=
  input ++ trailer input.length delimiter

theorem trailer_length (length : Nat) (delimiter : Byte) :
    (trailer length delimiter).length = rate - length % rate := by
  let residual := length % rate
  have bound : residual < 136 := Nat.mod_lt length (show 0 < rate by decide)
  change (if residual = 135 then [delimiter ||| 128]
    else [delimiter] ++ List.replicate (134 - residual) 0 ++ [128]).length = 136 - residual
  by_cases combined : residual = 135
  · simp [combined]
  · simp only [if_neg combined, List.length_append, List.length_replicate,
      List.length_cons, List.length_nil]
    omega

theorem framing_fills_rate (input : List Byte) (delimiter : Byte) :
    (frame input delimiter).length % rate = 0 ∧
    input.length < (frame input delimiter).length ∧
    (frame input delimiter).length ≤ input.length + rate := by
  have bound := Nat.mod_lt input.length (show 0 < rate by decide)
  simp only [frame, List.length_append, trailer_length, rate] at *
  omega

theorem framing_preserves_message (input : List Byte) (delimiter : Byte) :
    (frame input delimiter).take input.length = input := by
  simp [frame]

theorem last_byte_legacy_trailer (blocks : Nat) :
    trailer (136 * blocks + 135) 0x01 = [0x81] := by
  have residual : (136 * blocks + 135) % rate = 135 := by
    simp only [rate]
    omega
  rw [trailer, if_pos residual]
  decide

theorem full_block_legacy_trailer (blocks : Nat) :
    trailer (136 * blocks) 0x01 = [0x01] ++ List.replicate 134 0 ++ [0x80] := by
  simp [trailer, rate]

theorem legacy_and_sha3_have_distinct_frames (input : List Byte) :
    frame input 0x01 ≠ frame input 0x06 := by
  intro equal
  have tails : trailer input.length 0x01 = trailer input.length 0x06 := by
    simpa [frame] using congrArg (List.drop input.length) equal
  have first := congrArg List.head? tails
  by_cases combined : input.length % rate = 135
  · simp [trailer, combined] at first
  · simp [trailer, combined] at first

#print axioms trailer_length
#print axioms framing_fills_rate
#print axioms framing_preserves_message
#print axioms last_byte_legacy_trailer
#print axioms full_block_legacy_trailer
#print axioms legacy_and_sha3_have_distinct_frames

end Abc.Spec.Interop.LegacyKeccak
