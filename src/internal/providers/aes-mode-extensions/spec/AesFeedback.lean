import AesModeInstantiation

namespace Abc.Spec.AesModeExtensions

open AesModeInstantiation (blockBytes blockBytes_length)
open AesStorageModes (BlockCipher ctrTail ctr_tail_length ctr_tail_roundtrip)

abbrev Block := AesStorageModes.Block
abbrev Byte := AesStorageModes.Byte
abbrev Bytes := AesStorageModes.Bytes

-- SP 800-38A §6.3 with s = 8. The low eight register bits receive the
-- ciphertext byte on both sealing and opening.
def cfb8Next (register : Block) (ciphertext : Byte) : Block :=
  (register <<< 8) ||| ciphertext.zeroExtend 128

def cfb8Mask (encrypt : BlockCipher) (register : Block) : Byte :=
  (encrypt register).extractLsb' 120 8

def cfb8Seal (encrypt : BlockCipher) (iv : Block) : Bytes → Bytes
  | [] => []
  | byte :: rest =>
    let ciphertext := byte ^^^ cfb8Mask encrypt iv
    ciphertext :: cfb8Seal encrypt (cfb8Next iv ciphertext) rest

def cfb8Open (encrypt : BlockCipher) (iv : Block) : Bytes → Bytes
  | [] => []
  | byte :: rest =>
    (byte ^^^ cfb8Mask encrypt iv) :: cfb8Open encrypt (cfb8Next iv byte) rest

theorem cfb8_open_seal (encrypt : BlockCipher) (iv : Block) (input : Bytes) :
    cfb8Open encrypt iv (cfb8Seal encrypt iv input) = input := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cfb8Seal, cfb8Open, BitVec.xor_assoc, ih]

theorem cfb8_seal_open (encrypt : BlockCipher) (iv : Block) (input : Bytes) :
    cfb8Seal encrypt iv (cfb8Open encrypt iv input) = input := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cfb8Seal, cfb8Open, BitVec.xor_assoc, ih]

theorem cfb8_length (encrypt : BlockCipher) (iv : Block) (input : Bytes) :
    (cfb8Seal encrypt iv input).length = input.length := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cfb8Seal, ih]

-- SP 800-38A §6.3 with s = 128. The complete ciphertext block is the
-- next register value. Each element of this model is a complete block.
def cfb128Seal (encrypt : BlockCipher) (iv : Block) : List Block → List Block
  | [] => []
  | block :: rest =>
    let ciphertext := block ^^^ encrypt iv
    ciphertext :: cfb128Seal encrypt ciphertext rest

def cfb128Open (encrypt : BlockCipher) (iv : Block) : List Block → List Block
  | [] => []
  | ciphertext :: rest =>
    (ciphertext ^^^ encrypt iv) :: cfb128Open encrypt ciphertext rest

theorem cfb128_open_seal (encrypt : BlockCipher) (iv : Block) (input : List Block) :
    cfb128Open encrypt iv (cfb128Seal encrypt iv input) = input := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cfb128Seal, cfb128Open, BitVec.xor_assoc, ih]

theorem cfb128_seal_open (encrypt : BlockCipher) (iv : Block) (input : List Block) :
    cfb128Seal encrypt iv (cfb128Open encrypt iv input) = input := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cfb128Seal, cfb128Open, BitVec.xor_assoc, ih]

theorem cfb128_length (encrypt : BlockCipher) (iv : Block) (input : List Block) :
    (cfb128Seal encrypt iv input).length = input.length := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cfb128Seal, ih]

-- SP 800-38A §6.4. The register absorbs the AES output in both
-- directions. The last segment may use a prefix of its keystream.
def ofbCrypt (encrypt : BlockCipher) (iv : Block) : List Bytes → List Bytes
  | [] => []
  | segment :: rest =>
    let next := encrypt iv
    ctrTail (blockBytes next) segment :: ofbCrypt encrypt next rest

theorem ofb_roundtrip (encrypt : BlockCipher) (iv : Block) (input : List Bytes)
    (sized : ∀ segment ∈ input, segment.length ≤ 16) :
    ofbCrypt encrypt iv (ofbCrypt encrypt iv input) = input := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih =>
    have firstFits : first.length ≤ (blockBytes (encrypt iv)).length := by
      simpa [blockBytes_length] using sized first (by simp)
    have restFits : ∀ segment ∈ rest, segment.length ≤ 16 := by
      intro segment mem
      exact sized segment (by simp [mem])
    simp only [ofbCrypt, ctr_tail_roundtrip _ _ firstFits, ih _ restFits]

theorem ofb_segment_lengths (encrypt : BlockCipher) (iv : Block) (input : List Bytes)
    (sized : ∀ segment ∈ input, segment.length ≤ 16) :
    (ofbCrypt encrypt iv input).map List.length = input.map List.length := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih =>
    have firstFits : first.length ≤ (blockBytes (encrypt iv)).length := by
      simpa [blockBytes_length] using sized first (by simp)
    have restFits : ∀ segment ∈ rest, segment.length ≤ 16 := by
      intro segment mem
      exact sized segment (by simp [mem])
    simp only [ofbCrypt, List.map_cons, ctr_tail_length _ _ firstFits, ih _ restFits]

#print axioms cfb8_open_seal
#print axioms cfb8_seal_open
#print axioms cfb8_length
#print axioms cfb128_open_seal
#print axioms cfb128_seal_open
#print axioms cfb128_length
#print axioms ofb_roundtrip
#print axioms ofb_segment_lengths

end Abc.Spec.AesModeExtensions
