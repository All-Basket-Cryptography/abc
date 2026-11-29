import LegacyKeccak
import SpongeProfiles

namespace Abc.Spec.Interop.Keccak256Reference

open Abc.Spec.SpongeProfiles

theorem frame_matches_sponge (message : Bytes) (delimiter : Byte) :
    LegacyKeccak.frame message delimiter = finalPad (rate .s256) delimiter message := by
  have residual := Nat.mod_lt message.length (show 0 < 136 by decide)
  by_cases combined : message.length % 136 = 135
  · simp [LegacyKeccak.frame, LegacyKeccak.trailer, LegacyKeccak.rate, finalPad, rate, combined]
  · have fill : 136 - 1 - message.length % 136 ≠ 0 := by omega
    have zeros : 136 - 1 - message.length % 136 - 1 = 134 - message.length % 136 := by omega
    simp [LegacyKeccak.frame, LegacyKeccak.trailer, LegacyKeccak.rate, finalPad, rate,
      combined, fill, zeros, List.append_assoc]

def legacyState (message : Bytes) : KeccakVector :=
  (splitBlocks 136 (LegacyKeccak.frame message 0x01)).foldl
    (fun state block => keccakP false (keccakXor .s256 state block.toArray)) (Vector.replicate 25 0)

def digest (message : Bytes) : Bytes :=
  squeeze 136 (keccakOutput .s256) (keccakP false) 32 (legacyState message)

theorem digest_matches_full_rounds (message : Bytes) :
    digest message = keccak .s256 false 0x01 message 32 := by
  simp [digest, legacyState, frame_matches_sponge, keccak, keccakState, rate]

theorem digest_length (message : Bytes) : (digest message).length = 32 := by
  rw [digest_matches_full_rounds]
  exact keccak_length .s256 false 0x01 message 32

private def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

private def decodeHex : List Char → Bytes → Option Bytes
  | [], found => some found.reverse
  | a :: b :: rest, found => do
    let high ← hexDigit a
    let low ← hexDigit b
    decodeHex rest (BitVec.ofNat 8 (16 * high + low) :: found)
  | _, _ => none

def replay (path : String) : IO Unit := do
  let lines ← IO.FS.lines path
  let mut cases := 0
  for line in lines do
    if !line.startsWith "4|" then continue
    let ["4", _, messageHex, _, _, _, expectedHex] := line.splitOn "|" |
      throw (IO.userError "invalid Keccak-256 fixture row")
    let some message := decodeHex messageHex.toList [] |
      throw (IO.userError "invalid Keccak-256 fixture input")
    let some expected := decodeHex expectedHex.toList [] |
      throw (IO.userError "invalid Keccak-256 fixture output")
    if digest message != expected then
      throw (IO.userError s!"Keccak-256 digest mismatch in fixture case {cases + 1}")
    cases := cases + 1
  unless cases > 0 do
    throw (IO.userError "no Keccak-256 vectors supplied")
  IO.println s!"Lean Keccak-256 passed {cases} published and supplemental vectors"

#print axioms frame_matches_sponge
#print axioms digest_matches_full_rounds
#print axioms digest_length

end Abc.Spec.Interop.Keccak256Reference

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: lean --run Keccak256Reference.lean <vectors>")
  Abc.Spec.Interop.Keccak256Reference.replay path
