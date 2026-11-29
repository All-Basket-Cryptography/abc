import Init.Data.BitVec.Lemmas
import Init.Data.List.Nat.TakeDrop
import Init.Omega

namespace Abc.Spec.InteropDigests

abbrev Byte := BitVec 8
abbrev Bytes := List Byte
abbrev Word := BitVec 32

def encode (width value : Nat) : Bytes :=
  (List.range width).map fun index => BitVec.ofNat 8 (value / 256 ^ (width - 1 - index))

def pad (message : Bytes) : Bytes :=
  message ++ [0x80] ++ List.replicate ((119 - message.length % 64) % 64) 0 ++
    encode 8 (message.length * 8)

theorem pad_aligned (message : Bytes) : (pad message).length % 64 = 0 := by
  simp [pad, encode]
  omega

theorem pad_prefix (message : Bytes) : (pad message).take message.length = message := by
  simp [pad, List.append_assoc]

theorem accepted_bit_length (length : Nat) (fits : length < 2^31) : length * 8 < 2^64 := by
  omega

private def wordAt (block : Bytes) (index : Nat) : Word :=
  ((block.drop (4 * index)).take 4).foldl (fun word byte => (word <<< 8) ||| BitVec.ofNat 32 byte.toNat) 0

private def paddedBlocks (message : Bytes) : List Bytes :=
  let input := pad message
  (List.range (input.length / 64)).map fun index => (input.drop (64 * index)).take 64

structure Sha1State where
  a : Word
  b : Word
  c : Word
  d : Word
  e : Word

private def sha1Schedule (block : Bytes) : Array Word := Id.run do
  let mut words := (List.range 16 |>.map (wordAt block)).toArray
  for j in [16:80] do
    words := words.push ((words[j - 3]! ^^^ words[j - 8]! ^^^
      words[j - 14]! ^^^ words[j - 16]!).rotateLeft 1)
  return words

theorem sha1_schedule_indices (j : Nat) (start : 16 ≤ j) (finish : j < 80) :
    j - 3 < j ∧ j - 8 < j ∧ j - 14 < j ∧ j - 16 < j := by
  omega

private def sha1Round (state : Sha1State) (j : Nat) (word : Word) : Sha1State :=
  let ⟨a, b, c, d, e⟩ := state
  let (f, k) :=
    if j < 20 then ((b &&& c) ||| (~~~ b &&& d), (0x5a827999 : Word))
    else if j < 40 then (b ^^^ c ^^^ d, 0x6ed9eba1)
    else if j < 60 then ((b &&& c) ||| (b &&& d) ||| (c &&& d), 0x8f1bbcdc)
    else (b ^^^ c ^^^ d, 0xca62c1d6)
  ⟨a.rotateLeft 5 + f + e + k + word, a, b.rotateLeft 30, c, d⟩

private def sha1Compress (initial : Sha1State) (block : Bytes) : Sha1State :=
  let schedule := sha1Schedule block
  let final := (List.range 80).foldl (fun state j => sha1Round state j schedule[j]!) initial
  ⟨initial.a + final.a, initial.b + final.b, initial.c + final.c, initial.d + final.d, initial.e + final.e⟩

def sha1 (message : Bytes) : Bytes :=
  let initial : Sha1State := ⟨0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0⟩
  let state := (paddedBlocks message).foldl sha1Compress initial
  [state.a, state.b, state.c, state.d, state.e].flatMap (fun word => encode 4 word.toNat)

theorem sha1_digest_width (message : Bytes) : (sha1 message).length = 20 := by
  simp [sha1, encode]

structure Sm3State where
  a : Word
  b : Word
  c : Word
  d : Word
  e : Word
  f : Word
  g : Word
  h : Word

private def p0 (x : Word) := x ^^^ x.rotateLeft 9 ^^^ x.rotateLeft 17
private def p1 (x : Word) := x ^^^ x.rotateLeft 15 ^^^ x.rotateLeft 23

private def sm3Schedule (block : Bytes) : Array Word := Id.run do
  let mut words := (List.range 16 |>.map (wordAt block)).toArray
  for j in [16:68] do
    words := words.push (p1 (words[j - 16]! ^^^ words[j - 9]! ^^^
      words[j - 3]!.rotateLeft 15) ^^^ words[j - 13]!.rotateLeft 7 ^^^ words[j - 6]!)
  return words

theorem sm3_schedule_indices (j : Nat) (start : 16 ≤ j) (finish : j < 68) :
    j - 16 < j ∧ j - 9 < j ∧ j - 3 < j ∧ j - 13 < j ∧ j - 6 < j := by
  omega

theorem sm3_combined_word_in_range (j : Nat) (round : j < 64) :
    j < 68 ∧ j + 4 < 68 := by omega

private def sm3Round (state : Sm3State) (j : Nat) (word combined : Word) : Sm3State :=
  let ⟨a, b, c, d, e, f, g, h⟩ := state
  let t : Word := if j < 16 then 0x79cc4519 else 0x7a879d8a
  let ss1 := (a.rotateLeft 12 + e + t.rotateLeft j).rotateLeft 7
  let ss2 := ss1 ^^^ a.rotateLeft 12
  let ff := if j < 16 then a ^^^ b ^^^ c else (a &&& b) ||| (a &&& c) ||| (b &&& c)
  let gg := if j < 16 then e ^^^ f ^^^ g else (e &&& f) ||| (~~~ e &&& g)
  ⟨ff + d + ss2 + combined, a, b.rotateLeft 9, c,
    p0 (gg + h + ss1 + word), e, f.rotateLeft 19, g⟩

private def sm3Compress (initial : Sm3State) (block : Bytes) : Sm3State :=
  let schedule := sm3Schedule block
  let final := (List.range 64).foldl (fun state j =>
    sm3Round state j schedule[j]! (schedule[j]! ^^^ schedule[j + 4]!)) initial
  ⟨initial.a ^^^ final.a, initial.b ^^^ final.b, initial.c ^^^ final.c, initial.d ^^^ final.d,
    initial.e ^^^ final.e, initial.f ^^^ final.f, initial.g ^^^ final.g, initial.h ^^^ final.h⟩

def sm3 (message : Bytes) : Bytes :=
  let initial : Sm3State :=
    ⟨0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e⟩
  let state := (paddedBlocks message).foldl sm3Compress initial
  [state.a, state.b, state.c, state.d, state.e, state.f, state.g, state.h].flatMap
    (fun word => encode 4 word.toNat)

theorem sm3_digest_width (message : Bytes) : (sm3 message).length = 32 := by
  simp [sm3, encode]

private def asNatural (bytes : Bytes) : Nat := bytes.foldl (fun accum byte => 256 * accum + byte.toNat) 0

def vectors : IO Unit := do
  let abc : Bytes := [0x61, 0x62, 0x63]
  unless asNatural (sha1 []) == 0xda39a3ee5e6b4b0d3255bfef95601890afd80709 &&
         asNatural (sha1 abc) == 0xa9993e364706816aba3e25717850c26c9cd0d89d do
    throw (IO.userError "FIPS SHA-1 known answer mismatch")
  unless asNatural (sm3 abc) ==
      0x66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0 do
    throw (IO.userError "SM3 known answer mismatch")
  IO.println "SHA-1 and SM3 known answers passed (3 cases)"

#print axioms pad_aligned
#print axioms pad_prefix
#print axioms accepted_bit_length
#print axioms sha1_schedule_indices
#print axioms sha1_digest_width
#print axioms sm3_schedule_indices
#print axioms sm3_combined_word_in_range
#print axioms sm3_digest_width

end Abc.Spec.InteropDigests

def main : IO Unit := Abc.Spec.InteropDigests.vectors
