import Std

namespace Abc.Spec.AesStorageModes

abbrev Block := BitVec 128
abbrev Byte := BitVec 8
abbrev Bytes := List Byte
abbrev BlockCipher := Block → Block

-- SP 800-38A § 6.2. The caller supplies complete blocks and an IV.
def cbcSeal (encrypt : BlockCipher) (iv : Block) : List Block → List Block
  | [] => []
  | input :: remaining =>
    let wire := encrypt (input ^^^ iv)
    wire :: cbcSeal encrypt wire remaining

def cbcOpen (decrypt : BlockCipher) (iv : Block) : List Block → List Block
  | [] => []
  | wire :: remaining => (decrypt wire ^^^ iv) :: cbcOpen decrypt wire remaining

theorem cbc_open_seal (encrypt decrypt : BlockCipher)
    (inverse : ∀ input, decrypt (encrypt input) = input)
    (iv : Block) (input : List Block) :
    cbcOpen decrypt iv (cbcSeal encrypt iv input) = input := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih =>
    simp [cbcSeal, cbcOpen, inverse, BitVec.xor_assoc, ih]

theorem cbc_seal_open (encrypt decrypt : BlockCipher)
    (inverse : ∀ wire, encrypt (decrypt wire) = wire)
    (iv : Block) (wire : List Block) :
    cbcSeal encrypt iv (cbcOpen decrypt iv wire) = wire := by
  induction wire generalizing iv with
  | nil => rfl
  | cons first rest ih =>
    simp [cbcSeal, cbcOpen, inverse, BitVec.xor_assoc, ih]

theorem cbc_length (encrypt : BlockCipher) (iv : Block) (input : List Block) :
    (cbcSeal encrypt iv input).length = input.length := by
  induction input generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [cbcSeal, ih]

-- SP 800-38A § 6.5 and Appendix B. The big-endian counter runs across all 128 bits.
def ctrCounter (initial : Block) (offset : Nat) : Block :=
  BitVec.ofNat 128 (initial.toNat + offset)

def ctrFits (initial : Block) (blocks : Nat) : Prop :=
  initial.toNat + blocks ≤ 2 ^ 128

theorem ctr_counter_exact (initial : Block) (count index : Nat)
    (inRange : index < count) (fits : ctrFits initial count) :
    (ctrCounter initial index).toNat = initial.toNat + index := by
  unfold ctrFits at fits
  have bound : initial.toNat + index < 2 ^ 128 := by omega
  simp [ctrCounter, Nat.mod_eq_of_lt bound]

theorem ctr_counter_injective (initial : Block) (count first second : Nat)
    (firstInRange : first < count) (secondInRange : second < count)
    (fits : ctrFits initial count)
    (same : ctrCounter initial first = ctrCounter initial second) :
    first = second := by
  have values := congrArg BitVec.toNat same
  rw [ctr_counter_exact initial count first firstInRange fits,
    ctr_counter_exact initial count second secondInRange fits] at values
  omega

theorem ctr_fits_last_counter (initial : Block) (count : Nat) (positive : 0 < count) :
    ctrFits initial count ↔ initial.toNat + (count - 1) < 2 ^ 128 := by
  unfold ctrFits
  omega

def ctrBlocks (length : Nat) : Nat := (length + 15) / 16

theorem ctr_payload_guard (initial : Block) (length : Nat) (positive : 0 < length) :
    ctrFits initial (ctrBlocks length) ↔
      initial.toNat + (length - 1) / 16 < 2 ^ 128 := by
  have blocksPositive : 0 < ctrBlocks length := by
    unfold ctrBlocks
    omega
  rw [ctr_fits_last_counter initial (ctrBlocks length) blocksPositive]
  have lastOffset : ctrBlocks length - 1 = (length - 1) / 16 := by
    unfold ctrBlocks
    omega
  rw [lastOffset]

def ctrCrypt (encrypt : BlockCipher) (initial : Block) (offset : Nat) :
    List Block → List Block
  | [] => []
  | input :: remaining =>
    (input ^^^ encrypt (ctrCounter initial offset)) ::
      ctrCrypt encrypt initial (offset + 1) remaining

theorem ctr_roundtrip (encrypt : BlockCipher) (initial : Block) (offset : Nat)
    (input : List Block) :
    ctrCrypt encrypt initial offset (ctrCrypt encrypt initial offset input) = input := by
  induction input generalizing offset with
  | nil => rfl
  | cons first rest ih => simp [ctrCrypt, BitVec.xor_assoc, ih]

def ctrTail (mask data : Bytes) : Bytes :=
  List.zipWith (· ^^^ ·) data mask

theorem ctr_tail_length (mask data : Bytes) (enough : data.length ≤ mask.length) :
    (ctrTail mask data).length = data.length := by
  simp [ctrTail, Nat.min_eq_left enough]

theorem ctr_tail_roundtrip (mask data : Bytes) (enough : data.length ≤ mask.length) :
    ctrTail mask (ctrTail mask data) = data := by
  induction data generalizing mask with
  | nil => rfl
  | cons first rest ih =>
    cases mask with
    | nil => simp at enough
    | cons firstMask restMask =>
      have restFits : rest.length ≤ restMask.length := by simpa using enough
      simp [ctrTail, BitVec.xor_assoc, show List.zipWith (· ^^^ ·)
        (List.zipWith (· ^^^ ·) rest restMask) restMask = rest from ih restMask restFits]

-- SP 800-38E and IEEE 1619. Interpret the tweak as a little-endian field element.
def xtsAdvance (tweak : Block) : Block :=
  (tweak <<< 1) ^^^ (if tweak.getLsbD 127 then 0x87 else 0)

def xex (cipher : BlockCipher) (tweak input : Block) : Block :=
  cipher (input ^^^ tweak) ^^^ tweak

theorem xex_inverse (encrypt decrypt : BlockCipher)
    (inverse : ∀ input, decrypt (encrypt input) = input) (tweak input : Block) :
    xex decrypt tweak (xex encrypt tweak input) = input := by
  simp [xex, inverse, BitVec.xor_assoc]

def xtsBlocks (cipher : BlockCipher) (tweak : Block) : List Block → List Block
  | [] => []
  | input :: rest => xex cipher tweak input :: xtsBlocks cipher (xtsAdvance tweak) rest

theorem xts_blocks_roundtrip (encrypt decrypt : BlockCipher)
    (inverse : ∀ input, decrypt (encrypt input) = input)
    (tweak : Block) (input : List Block) :
    xtsBlocks decrypt tweak (xtsBlocks encrypt tweak input) = input := by
  induction input generalizing tweak with
  | nil => rfl
  | cons first rest ih => simp [xtsBlocks, xex_inverse encrypt decrypt inverse, ih]

-- A partial last block shares the preceding full block. The two supplied
-- transformations are XEX at the current tweak and at its successor.
def xtsSteal (current next : Bytes → Bytes) (full tail : Bytes) : Bytes × Bytes :=
  let intermediate := current full
  (next (tail ++ intermediate.drop tail.length), intermediate.take tail.length)

def xtsRestore (current next : Bytes → Bytes) (full tail : Bytes) : Bytes × Bytes :=
  let intermediate := next full
  (current (tail ++ intermediate.drop tail.length), intermediate.take tail.length)

theorem xts_steal_lengths (current next : Bytes → Bytes) (full tail : Bytes)
    (fullBlock : full.length = 16) (tailFits : tail.length < 16)
    (currentWidth : ∀ input : Bytes, input.length = 16 → (current input).length = 16)
    (nextWidth : ∀ input : Bytes, input.length = 16 → (next input).length = 16) :
    (xtsSteal current next full tail).1.length = 16 ∧
      (xtsSteal current next full tail).2.length = tail.length := by
  have midWidth := currentWidth full fullBlock
  have spliceWidth : (tail ++ (current full).drop tail.length).length = 16 := by
    simp only [List.length_append, List.length_drop, midWidth]
    omega
  unfold xtsSteal
  exact ⟨nextWidth _ spliceWidth, by
    simp [List.length_take, midWidth, Nat.min_eq_left (Nat.le_of_lt tailFits)]⟩

theorem xts_steal_roundtrip
    (encryptCurrent encryptNext decryptCurrent decryptNext : Bytes → Bytes)
    (currentWidth : ∀ input : Bytes, input.length = 16 → (encryptCurrent input).length = 16)
    (currentInverse : ∀ input : Bytes, input.length = 16 → decryptCurrent (encryptCurrent input) = input)
    (nextInverse : ∀ input : Bytes, input.length = 16 → decryptNext (encryptNext input) = input)
    (full tail : Bytes) (fullBlock : full.length = 16) (tailFits : tail.length < 16) :
    let wire := xtsSteal encryptCurrent encryptNext full tail
    xtsRestore decryptCurrent decryptNext wire.1 wire.2 = (full, tail) := by
  have midWidth := currentWidth full fullBlock
  have tailLen : ((encryptCurrent full).take tail.length).length = tail.length := by
    simp [List.length_take, midWidth, Nat.min_eq_left (Nat.le_of_lt tailFits)]
  have spliceWidth : (tail ++ (encryptCurrent full).drop tail.length).length = 16 := by
    simp only [List.length_append, List.length_drop, midWidth]
    omega
  simp only [xtsSteal, xtsRestore, nextInverse _ spliceWidth, tailLen]
  rw [List.drop_left, List.take_left, List.take_append_drop, currentInverse _ fullBlock]

#print axioms cbc_open_seal
#print axioms cbc_seal_open
#print axioms cbc_length
#print axioms ctr_counter_exact
#print axioms ctr_counter_injective
#print axioms ctr_fits_last_counter
#print axioms ctr_payload_guard
#print axioms ctr_roundtrip
#print axioms ctr_tail_length
#print axioms ctr_tail_roundtrip
#print axioms xex_inverse
#print axioms xts_blocks_roundtrip
#print axioms xts_steal_lengths
#print axioms xts_steal_roundtrip

end Abc.Spec.AesStorageModes
