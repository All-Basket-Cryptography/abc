import Init.Data.BitVec.Lemmas
import Init.Data.List.FinRange
import Init.Data.List.Nat.TakeDrop
import Init.Data.Vector.Basic
import Init.Omega

namespace Abc.Spec.Ripemd160

abbrev Byte := BitVec 8
abbrev Bytes := List Byte
abbrev Word := BitVec 32

-- Dobbertin, Bosselaers and Preneel, RIPEMD-160, Fast Software Encryption 1996.
-- https://homes.esat.kuleuven.be/~bosselae/ripemd/rmd160.txt
private def leftWords : Vector (Fin 16) 80 := #v[
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]

private def rightWords : Vector (Fin 16) 80 := #v[
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]

private def leftRotations : Vector (Fin 32) 80 := #v[
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]

private def rightRotations : Vector (Fin 32) 80 := #v[
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]

private def leftConstants : Vector Word 5 :=
  #v[0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e]

private def rightConstants : Vector Word 5 :=
  #v[0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0]

def phase (step : Fin 80) : Fin 5 := ⟨step.val / 16, by omega⟩
def reversePhase (step : Fin 80) : Fin 5 := ⟨4 - (phase step).val, by omega⟩

def wordIndex (right : Bool) (step : Fin 80) : Fin 16 :=
  (if right then rightWords else leftWords)[step.val]

def rotation (right : Bool) (step : Fin 80) : Fin 32 :=
  (if right then rightRotations else leftRotations)[step.val]

def wordByteIndex (word : Fin 16) (byte : Fin 4) : Fin 64 :=
  ⟨4 * word.val + byte.val, by omega⟩

theorem schedule_indices (right : Bool) (step : Fin 80) :
    (phase step).val < 5 ∧ (reversePhase step).val < 5 ∧
    (wordIndex right step).val < 16 ∧ (rotation right step).val < 32 :=
  ⟨(phase step).isLt, (reversePhase step).isLt, (wordIndex right step).isLt, (rotation right step).isLt⟩

theorem schedule_byte_index (right : Bool) (step : Fin 80) (byte : Fin 4) :
    4 * (wordIndex right step).val + byte.val < 64 :=
  (wordByteIndex (wordIndex right step) byte).isLt

def littleEndian (width value : Nat) : Bytes :=
  List.ofFn fun index : Fin width => BitVec.ofNat 8 (value / 256 ^ index.val)

theorem little_endian_byte (width value : Nat) (index : Fin width) :
    (littleEndian width value)[index.val]'(by simp [littleEndian]) =
      BitVec.ofNat 8 (value / 256 ^ index.val) := by
  simp [littleEndian]

def paddingPrefix (message : Bytes) : Bytes :=
  message ++ [0x80] ++ List.replicate ((119 - message.length % 64) % 64) 0

def pad (message : Bytes) : Bytes :=
  paddingPrefix message ++ littleEndian 8 (8 * message.length)

theorem pad_alignment (message : Bytes) :
    (pad message).length % 64 = 0 ∧
    message.length + 9 ≤ (pad message).length ∧
    (pad message).length ≤ message.length + 72 := by
  simp [pad, paddingPrefix, littleEndian]
  omega

theorem pad_preserves_message (message : Bytes) : (pad message).take message.length = message := by
  simp [pad, paddingPrefix, List.append_assoc]

theorem pad_little_endian_length (message : Bytes) :
    (pad message).drop (paddingPrefix message).length = littleEndian 8 (8 * message.length) := by
  simp [pad]

theorem bit_length_fits (bytes : Nat) (fits : bytes < 2 ^ 61) : 8 * bytes < 2 ^ 64 := by
  omega

theorem block_byte_index (size : Nat) (block : Fin (size / 64)) (byte : Fin 64) :
    64 * block.val + byte.val < size := by
  omega

private def blockAt (input : Array Byte) (block : Fin (input.size / 64)) : Vector Byte 64 :=
  Vector.ofFn fun byte => input[64 * block.val + byte.val]'(block_byte_index input.size block byte)

private def readWord (block : Vector Byte 64) (index : Fin 16) : Word :=
  (List.finRange 4).foldl (fun word (byte : Fin 4) =>
    word ||| (BitVec.ofNat 32 block[(wordByteIndex index byte).val].toNat <<< (8 * byte.val))) 0

private structure State where
  a : Word
  b : Word
  c : Word
  d : Word
  e : Word

private def nonlinear (part : Fin 5) (x y z : Word) : Word :=
  match part.val with
  | 0 => x ^^^ y ^^^ z
  | 1 => (x &&& y) ||| (~~~x &&& z)
  | 2 => (x ||| ~~~y) ^^^ z
  | 3 => (x &&& z) ||| (y &&& ~~~z)
  | _ => x ^^^ (y ||| ~~~z)

private def round (words : Vector Word 16) (right : Bool) (state : State) (step : Fin 80) : State :=
  let ⟨a, b, c, d, e⟩ := state
  let constant := (if right then rightConstants else leftConstants)[(phase step).val]
  let value := a + nonlinear (if right then reversePhase step else phase step) b c d
    + words[(wordIndex right step).val] + constant
  ⟨e, value.rotateLeft (rotation right step).val + e, b, c.rotateLeft 10, d⟩

private def compress (state : State) (block : Vector Byte 64) : State :=
  let words := Vector.ofFn (readWord block)
  let left := (List.finRange 80).foldl (round words false) state
  let right := (List.finRange 80).foldl (round words true) state
  ⟨state.b + left.c + right.d, state.c + left.d + right.e, state.d + left.e + right.a,
    state.e + left.a + right.b, state.a + left.b + right.c⟩

def ripemd160 (message : Bytes) : Bytes :=
  let input := (pad message).toArray
  let initial : State := ⟨0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0⟩
  let final := (List.finRange (input.size / 64)).foldl
    (fun state index => compress state (blockAt input index)) initial
  [final.a, final.b, final.c, final.d, final.e].flatMap fun word => littleEndian 4 word.toNat

theorem digest_width (message : Bytes) : (ripemd160 message).length = 20 := by
  simp [ripemd160, littleEndian]

#print axioms schedule_indices
#print axioms schedule_byte_index
#print axioms little_endian_byte
#print axioms pad_alignment
#print axioms pad_preserves_message
#print axioms pad_little_endian_length
#print axioms bit_length_fits
#print axioms block_byte_index
#print axioms digest_width

private def vector (input : String) (expected : Bytes) : IO Unit := do
  let message := input.toUTF8.data.toList.map fun byte => BitVec.ofNat 8 byte.toNat
  unless ripemd160 message == expected do
    throw (IO.userError s!"RIPEMD-160 known answer failed for {input.length} bytes")
  IO.println s!"RIPEMD-160 known answer passed for {input.length} bytes"

def main : IO Unit := do
  vector "" [0x9c, 0x11, 0x85, 0xa5, 0xc5, 0xe9, 0xfc, 0x54, 0x61, 0x28,
    0x08, 0x97, 0x7e, 0xe8, 0xf5, 0x48, 0xb2, 0x25, 0x8d, 0x31]
  vector "abc" [0x8e, 0xb2, 0x08, 0xf7, 0xe0, 0x5d, 0x98, 0x7a, 0x9b, 0x04,
    0x4a, 0x8e, 0x98, 0xc6, 0xb0, 0x87, 0xf1, 0x5a, 0x0b, 0xfc]
  vector "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    [0x12, 0xa0, 0x53, 0x38, 0x4a, 0x9c, 0x0c, 0x88, 0xe4, 0x05,
    0xa0, 0x6c, 0x27, 0xdc, 0xf4, 0x9a, 0xda, 0x62, 0xeb, 0x2b]
  vector ("1234567890123456789012345678901234567890" ++ "1234567890123456789012345678901234567890")
    [0x9b, 0x75, 0x2e, 0x45, 0x57, 0x3d, 0x4b, 0x39, 0xf4, 0xdb,
     0xd3, 0x32, 0x3c, 0xab, 0x82, 0xbf, 0x63, 0x32, 0x6b, 0xfb]

end Abc.Spec.Ripemd160

def main : IO Unit := Abc.Spec.Ripemd160.main
