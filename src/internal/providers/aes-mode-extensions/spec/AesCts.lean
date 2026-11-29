import AesFeedback

namespace Abc.Spec.AesModeExtensions

open AesModeInstantiation (blockBytes parseBlock blockBytes_length
  parseBlock_blockBytes blockBytes_parseBlock)
open AesStorageModes (BlockCipher cbcSeal cbcOpen cbc_open_seal cbc_length
  ctrTail ctr_tail_length ctr_tail_roundtrip)

inductive CtsOrder where
  | cs1 | cs2 | cs3
  deriving DecidableEq, Repr

def CtsOrder.swaps (mode : CtsOrder) (tailLength : Nat) : Bool :=
  match mode with
  | .cs1 => false
  | .cs2 => decide (tailLength < 16)
  | .cs3 => true

-- The final ciphertext block is E((tail padded with zeros) XOR stolen).
-- Split that XOR at the tail length to show where the stolen suffix survives.
def ctsTailSeal (encrypt : BlockCipher) (chain full : Block) (tail : Bytes) :
    Bytes × Block :=
  let stolen := blockBytes (encrypt (full ^^^ chain))
  let short := stolen.take tail.length
  let mixed := ctrTail short tail ++ stolen.drop tail.length
  (short, encrypt (parseBlock mixed))

def ctsTailOpen (decrypt : BlockCipher) (chain : Block) (short : Bytes) (wire : Block) :
    Block × Bytes :=
  let mixed := blockBytes (decrypt wire)
  let stolen := parseBlock (short ++ mixed.drop short.length)
  (decrypt stolen ^^^ chain, ctrTail short (mixed.take short.length))

private theorem xor_zero_bytes (data : Bytes) :
    ctrTail data (List.replicate data.length 0) = data := by
  induction data with
  | nil => rfl
  | cons byte rest ih => simp [ctrTail, List.replicate_succ, ctrTail] at ih ⊢; exact ih

theorem cts_mixing_matches_padded_cbc (stolen tail : Bytes)
    (width : stolen.length = 16) (fits : tail.length ≤ 16) :
    let leading := stolen.take tail.length
    let suffix := stolen.drop tail.length
    ctrTail leading tail ++ suffix =
      ctrTail stolen (tail ++ List.replicate (16 - tail.length) 0) := by
  let leading := stolen.take tail.length
  let suffix := stolen.drop tail.length
  have leadWidth : tail.length = leading.length := by
    simp [leading, width, Nat.min_eq_left fits]
  have suffixWidth : suffix.length = 16 - tail.length := by simp [suffix, width]
  calc
    ctrTail leading tail ++ suffix =
        ctrTail leading tail ++ ctrTail suffix (List.replicate (16 - tail.length) 0) := by
      rw [← suffixWidth, xor_zero_bytes]
    _ = ctrTail (leading ++ suffix) (tail ++ List.replicate (16 - tail.length) 0) := by
      simp only [ctrTail, List.zipWith_append leadWidth]
    _ = ctrTail stolen (tail ++ List.replicate (16 - tail.length) 0) := by
      rw [show leading ++ suffix = stolen from List.take_append_drop _ _]

theorem cts_short_length (encrypt : BlockCipher) (chain full : Block) (tail : Bytes)
    (fits : tail.length ≤ 16) :
    (ctsTailSeal encrypt chain full tail).1.length = tail.length := by
  simp [ctsTailSeal, blockBytes_length, Nat.min_eq_left fits]

theorem cts_tail_open_seal (encrypt decrypt : BlockCipher)
    (inverse : ∀ block, decrypt (encrypt block) = block)
    (chain full : Block) (tail : Bytes) (fits : tail.length ≤ 16) :
    let wire := ctsTailSeal encrypt chain full tail
    ctsTailOpen decrypt chain wire.1 wire.2 = (full, tail) := by
  let stolen := blockBytes (encrypt (full ^^^ chain))
  let short := stolen.take tail.length
  let xored := ctrTail short tail
  let mixed := xored ++ stolen.drop tail.length
  have stolenWidth : stolen.length = 16 := blockBytes_length _
  have shortWidth : short.length = tail.length := by
    simp [short, stolenWidth, Nat.min_eq_left fits]
  have enough : tail.length ≤ short.length := by omega
  have xorWidth : xored.length = tail.length := ctr_tail_length _ _ enough
  have mixedWidth : mixed.length = 16 := by
    simp only [mixed, List.length_append, List.length_drop, xorWidth, stolenWidth]
    omega
  have recoveredSuffix : mixed.drop short.length = stolen.drop tail.length := by
    exact List.drop_left' (xorWidth.trans shortWidth.symm)
  have recoveredPrefix : mixed.take short.length = xored := by
    exact List.take_left' (xorWidth.trans shortWidth.symm)
  have recoveredBlock : short ++ stolen.drop tail.length = stolen :=
    List.take_append_drop _ _
  change ctsTailOpen decrypt chain short (encrypt (parseBlock mixed)) = _
  simp only [ctsTailOpen, inverse, blockBytes_parseBlock _ mixedWidth,
    recoveredSuffix, recoveredPrefix, recoveredBlock]
  change (decrypt (parseBlock (blockBytes (encrypt (full ^^^ chain)))) ^^^ chain,
    ctrTail short (ctrTail short tail)) = _
  simp [parseBlock_blockBytes, inverse, BitVec.xor_assoc, ctr_tail_roundtrip _ _ enough]

def ctsEncodeTail (mode : CtsOrder) (short : Bytes) (wire : Block) : Bytes :=
  if mode.swaps short.length then blockBytes wire ++ short else short ++ blockBytes wire

def ctsDecodeTail (mode : CtsOrder) (tailLength : Nat) (packet : Bytes) : Bytes × Block :=
  if mode.swaps tailLength then (packet.drop 16, parseBlock (packet.take 16))
  else (packet.take tailLength, parseBlock (packet.drop tailLength))

theorem cts_decode_encode_tail (mode : CtsOrder) (short : Bytes) (wire : Block) :
    ctsDecodeTail mode short.length (ctsEncodeTail mode short wire) = (short, wire) := by
  by_cases swapped : mode.swaps short.length = true
  · simp [ctsEncodeTail, ctsDecodeTail, swapped,
      List.drop_left' (blockBytes_length wire), List.take_left' (blockBytes_length wire),
      parseBlock_blockBytes]
  · simp [ctsEncodeTail, ctsDecodeTail, swapped,
      parseBlock_blockBytes]

theorem cts_tail_wire_length (mode : CtsOrder) (short : Bytes) (wire : Block) :
    (ctsEncodeTail mode short wire).length = 16 + short.length := by
  by_cases swapped : mode.swaps short.length = true
  · simp [ctsEncodeTail, swapped, blockBytes_length]
  · simp [ctsEncodeTail, swapped, blockBytes_length, Nat.add_comm]

theorem cs1_wire_order (short : Bytes) (wire : Block) :
    ctsEncodeTail .cs1 short wire = short ++ blockBytes wire := rfl

theorem cs2_wire_order_aligned (short : Bytes) (wire : Block) (full : short.length = 16) :
    ctsEncodeTail .cs2 short wire = short ++ blockBytes wire := by
  simp [ctsEncodeTail, CtsOrder.swaps, full]

theorem cs2_wire_order_partial (short : Bytes) (wire : Block) (shorter : short.length < 16) :
    ctsEncodeTail .cs2 short wire = blockBytes wire ++ short := by
  simp [ctsEncodeTail, CtsOrder.swaps, shorter]

theorem cs3_wire_order (short : Bytes) (wire : Block) :
    ctsEncodeTail .cs3 short wire = blockBytes wire ++ short := rfl

def ctsSealPacket (mode : CtsOrder) (encrypt : BlockCipher) (iv : Block)
    (preceding : List Block) (full : Block) (tail : Bytes) : List Block × Bytes :=
  let wirePrefix := cbcSeal encrypt iv preceding
  let stolen := ctsTailSeal encrypt (wirePrefix.getLastD iv) full tail
  (wirePrefix, ctsEncodeTail mode stolen.1 stolen.2)

def ctsOpenPacket (mode : CtsOrder) (decrypt : BlockCipher) (iv : Block) (tailLength : Nat)
    (wirePrefix : List Block) (wireTail : Bytes) : List Block × Block × Bytes :=
  let stolen := ctsDecodeTail mode tailLength wireTail
  let lastBlocks := ctsTailOpen decrypt (wirePrefix.getLastD iv) stolen.1 stolen.2
  (cbcOpen decrypt iv wirePrefix, lastBlocks)

theorem cts_open_seal (mode : CtsOrder) (encrypt decrypt : BlockCipher)
    (inverse : ∀ block, decrypt (encrypt block) = block)
    (iv : Block) (preceding : List Block) (full : Block) (tail : Bytes)
    (fits : tail.length ≤ 16) :
    let wire := ctsSealPacket mode encrypt iv preceding full tail
    ctsOpenPacket mode decrypt iv tail.length wire.1 wire.2 = (preceding, full, tail) := by
  let wirePrefix := cbcSeal encrypt iv preceding
  let stolen := ctsTailSeal encrypt (wirePrefix.getLastD iv) full tail
  have width : stolen.1.length = tail.length := cts_short_length _ _ _ _ fits
  have parsed : ctsDecodeTail mode tail.length (ctsEncodeTail mode stolen.1 stolen.2) = stolen := by
    rw [← width, cts_decode_encode_tail]
  change (cbcOpen decrypt iv wirePrefix,
    ctsTailOpen decrypt (wirePrefix.getLastD iv)
      (ctsDecodeTail mode tail.length (ctsEncodeTail mode stolen.1 stolen.2)).1
      (ctsDecodeTail mode tail.length (ctsEncodeTail mode stolen.1 stolen.2)).2) = _
  rw [parsed, cbc_open_seal _ _ inverse]
  rw [cts_tail_open_seal encrypt decrypt inverse _ full tail fits]

theorem cts_seal_length (mode : CtsOrder) (encrypt : BlockCipher) (iv : Block)
    (preceding : List Block) (full : Block) (tail : Bytes) (fits : tail.length ≤ 16) :
    let wire := ctsSealPacket mode encrypt iv preceding full tail
    16 * wire.1.length + wire.2.length = 16 * preceding.length + 16 + tail.length := by
  simp [ctsSealPacket, cbc_length, cts_tail_wire_length, cts_short_length _ _ _ _ fits,
    Nat.add_assoc]

-- The 16-byte case has just one CBC ciphertext block for all orders.
def ctsSealSingle (encrypt : BlockCipher) (iv input : Block) : Block :=
  encrypt (input ^^^ iv)

def ctsOpenSingle (decrypt : BlockCipher) (iv input : Block) : Block :=
  decrypt input ^^^ iv

theorem cts_single_roundtrip (encrypt decrypt : BlockCipher)
    (inverse : ∀ block, decrypt (encrypt block) = block) (iv input : Block) :
    ctsOpenSingle decrypt iv (ctsSealSingle encrypt iv input) = input := by
  simp [ctsOpenSingle, ctsSealSingle, inverse, BitVec.xor_assoc]

-- The byte-oriented interface permits exactly one block and all longer inputs.
def ctsTailLength (size : Nat) : Nat := (size - 1) % 16 + 1

theorem cts_tail_bounds (size : Nat) (multi : 16 < size) :
    0 < ctsTailLength size ∧ ctsTailLength size ≤ 16 ∧
      16 + ctsTailLength size ≤ size ∧ (size - 16 - ctsTailLength size) % 16 = 0 := by
  unfold ctsTailLength
  have lower : 16 ≤ size - 1 := by omega
  have width : (size - 1) % 16 < 16 := Nat.mod_lt _ (by decide)
  omega

#print axioms cts_short_length
#print axioms cts_mixing_matches_padded_cbc
#print axioms cts_tail_open_seal
#print axioms cts_decode_encode_tail
#print axioms cts_tail_wire_length
#print axioms cs1_wire_order
#print axioms cs2_wire_order_aligned
#print axioms cs2_wire_order_partial
#print axioms cs3_wire_order
#print axioms cts_open_seal
#print axioms cts_seal_length
#print axioms cts_single_roundtrip
#print axioms cts_tail_bounds

end Abc.Spec.AesModeExtensions
