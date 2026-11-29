import Init.Data.BitVec.Lemmas
import Init.Data.List.Lemmas
import Init.Omega

namespace Abc.Spec.AesModes

abbrev Block := BitVec 128
abbrev Word := BitVec 64
abbrev Bytes := List UInt8

-- Reduction by 0x87 is in the 128-bit big-endian CMAC polynomial.
def cmacDouble (value : Block) : Block :=
  (value <<< 1) ^^^ (if value.msb then 0x87 else 0)

def cmacChain (aes : Block → Block) (initial : Block) (blocks : List Block) : Block :=
  blocks.foldl (fun state block => aes (state ^^^ block)) initial

theorem cmac_chain_append (aes : Block → Block) (initial : Block) (left right : List Block) :
    cmacChain aes initial (left ++ right) = cmacChain aes (cmacChain aes initial left) right := by
  simp [cmacChain, List.foldl_append]

def cmacFinish (aes : Block → Block) (previous final : Block) (complete : Bool) : Block :=
  let k1 := cmacDouble (aes 0)
  aes (previous ^^^ final ^^^ (if complete then k1 else cmacDouble k1))

def cmacPad (input : Bytes) : Bytes :=
  input ++ [0x80] ++ List.replicate (15 - input.length) 0

theorem cmac_partial_width (input : Bytes) (short : input.length < 16) :
    (cmacPad input).length = 16 := by
  simp [cmacPad]
  omega

theorem cmac_partial_recovers (input : Bytes) :
    (cmacPad input).take input.length = input := by
  simp [cmacPad]

theorem cmac_empty_uses_second_subkey (aes : Block → Block) :
    cmacFinish aes 0 0x80000000000000000000000000000000 false =
      aes (0x80000000000000000000000000000000 ^^^ cmacDouble (cmacDouble (aes 0))) := by
  simp [cmacFinish]

-- RFC 5297 clears bits 63 and 31, counting from the least significant bit.
def sivCounter (synthetic : Block) : Block := synthetic &&& 0xffffffffffffffff7fffffff7fffffff

@[simp] theorem siv_counter_63 (tag : Block) : (sivCounter tag).getLsbD 63 = false := by
  simp [sivCounter]

@[simp] theorem siv_counter_31 (tag : Block) : (sivCounter tag).getLsbD 31 = false := by
  simp [sivCounter]

def sivSeal (s2v : Bytes → Bytes → Block) (ctr : Block → Bytes → Bytes)
    (context plaintext : Bytes) : Block × Bytes :=
  let tag := s2v context plaintext
  (tag, ctr (sivCounter tag) plaintext)

def sivOpen (s2v : Bytes → Bytes → Block) (ctr : Block → Bytes → Bytes)
    (context : Bytes) (packet : Block × Bytes) : Option Bytes :=
  let (tag, ciphertext) := packet
  let plaintext := ctr (sivCounter tag) ciphertext
  if s2v context plaintext = tag then some plaintext else none

theorem siv_roundtrip (s2v : Bytes → Bytes → Block) (ctr : Block → Bytes → Bytes)
    (undo : ∀ counter bytes, ctr counter (ctr counter bytes) = bytes) (context plaintext : Bytes) :
    sivOpen s2v ctr context (sivSeal s2v ctr context plaintext) = some plaintext := by
  simp [sivOpen, sivSeal, undo]

theorem siv_release_iff (s2v : Bytes → Bytes → Block) (ctr : Block → Bytes → Bytes)
    (context ciphertext plaintext : Bytes) (tag : Block) :
    sivOpen s2v ctr context (tag, ciphertext) = some plaintext ↔
      ctr (sivCounter tag) ciphertext = plaintext ∧ s2v context plaintext = tag := by
  simp only [sivOpen]
  split <;> rename_i condition
  · simp only [Option.some.injEq]
    exact ⟨fun equal => ⟨equal, equal ▸ condition⟩, And.left⟩
  · constructor
    · intro impossible
      cases impossible
    · intro ⟨equal, valid⟩
      exact False.elim (condition (equal ▸ valid))

#print axioms cmac_chain_append
#print axioms cmac_partial_width
#print axioms cmac_partial_recovers
#print axioms cmac_empty_uses_second_subkey
#print axioms siv_counter_63
#print axioms siv_counter_31
#print axioms siv_roundtrip
#print axioms siv_release_iff

end Abc.Spec.AesModes
