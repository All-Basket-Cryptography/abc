/- Fixed-profile byte model for SP 800-38C §§ A.2–A.3 and 6.
   AES block encryption is a fixed-width function parameter. -/
import Std

namespace Abc.AesAeadProfiles

abbrev Byte := BitVec 8
abbrev Block := Vector Byte 16
abbrev Nonce := Vector Byte 12
abbrev Encrypt := Block → Block

def maxCcmPayload : Nat := 16_777_215
def maxGcmPayload : Nat := 2_147_483_631
def maxAad : Nat := 2_147_483_647

def be24 (n : Nat) : List Byte :=
  [BitVec.ofNat 8 (n / 65536), BitVec.ofNat 8 (n / 256), BitVec.ofNat 8 n]

def be32 (n : Nat) : List Byte :=
  [BitVec.ofNat 8 (n / 16777216), BitVec.ofNat 8 (n / 65536),
   BitVec.ofNat 8 (n / 256), BitVec.ofNat 8 n]

def aadLengthBytes (length : Nat) : List Byte :=
  if length = 0 then []
  else if length < 65280 then [BitVec.ofNat 8 (length / 256), BitVec.ofNat 8 length]
  else [0xff, 0xfe] ++ be32 length

def flags (hasAad : Bool) : Byte := if hasAad then 0x7a else 0x3a

def initialBytes (nonce : Nonce) (hasAad : Bool) (size : Nat) : List Byte :=
  [flags hasAad] ++ nonce.toList ++ be24 size

def counterBytes (nonce : Nonce) (index : Nat) : List Byte :=
  ([0x02] ++ nonce.toList) ++ be24 index

def gcmInitialBytes (nonce : Nonce) : List Byte :=
  nonce.toList ++ [0, 0, 0, 1]

def toBlock (bytes : List Byte) : Block :=
  Vector.ofFn fun index => bytes[index.val]?.getD 0

def toBlocks (bytes : List Byte) : List Block :=
  (List.range ((bytes.length + 15) / 16)).map fun i =>
    toBlock ((bytes.drop (16 * i)).take 16)

def xorBlock (a b : Block) : Block :=
  Vector.ofFn fun i => a[i] ^^^ b[i]

def cbcStep (encrypt : Encrypt) (state input : Block) : Block :=
  encrypt (xorBlock state input)

def cbcMac (encrypt : Encrypt) (nonce : Nonce) (aad plaintext : List Byte) : Block :=
  let initial := encrypt (toBlock (initialBytes nonce (!aad.isEmpty) plaintext.length))
  let aadBlocks := toBlocks (aadLengthBytes aad.length ++ aad)
  (aadBlocks ++ toBlocks plaintext).foldl (cbcStep encrypt) initial

def maskedTag (encrypt : Encrypt) (nonce : Nonce) (aad plaintext : List Byte) : Block :=
  xorBlock (cbcMac encrypt nonce aad plaintext) (encrypt (toBlock (counterBytes nonce 0)))

def payloadIndex (offset : Nat) : Nat := offset / 16 + 1

def byteMask (encrypt : Encrypt) (nonce : Nonce) (offset : Nat) : Byte :=
  let block := encrypt (toBlock (counterBytes nonce (payloadIndex offset)))
  block[offset % 16]'(Nat.mod_lt _ (by decide))

def xorAt (mask : Nat → Byte) (offset : Nat) : List Byte → List Byte
  | [] => []
  | x :: xs => (x ^^^ mask offset) :: xorAt mask (offset + 1) xs

def ccmCtr (encrypt : Encrypt) (nonce : Nonce) (payload : List Byte) : List Byte :=
  xorAt (byteMask encrypt nonce) 0 payload

def admissible (aad payload : List Byte) : Bool :=
  decide (aad.length ≤ maxAad ∧ payload.length ≤ maxCcmPayload)

structure Packet where
  body : List Byte
  tag : Block

def sealPacket (encrypt : Encrypt) (nonce : Nonce) (aad plaintext : List Byte) : Option Packet :=
  if admissible aad plaintext then
    some ⟨ccmCtr encrypt nonce plaintext, maskedTag encrypt nonce aad plaintext⟩
  else none

def openPacket (encrypt : Encrypt) (nonce : Nonce) (aad : List Byte)
    (packet : Packet) : Option (List Byte) :=
  if admissible aad packet.body then
    let plaintext := ccmCtr encrypt nonce packet.body
    if maskedTag encrypt nonce aad plaintext = packet.tag then some plaintext else none
  else none

theorem initial_width (nonce : Nonce) (hasAad : Bool) (n : Nat) :
    (initialBytes nonce hasAad n).length = 16 := by
  simp [initialBytes, be24]

theorem counter_width (nonce : Nonce) (n : Nat) :
    (counterBytes nonce n).length = 16 := by
  simp [counterBytes, be24]

theorem aad_empty_prefix : aadLengthBytes 0 = [] := by decide

theorem aad_short_prefix (n : Nat) (positive : 0 < n) (short : n < 65280) :
    aadLengthBytes n = [BitVec.ofNat 8 (n / 256), BitVec.ofNat 8 n] := by
  simp [aadLengthBytes, Nat.ne_of_gt positive, short]

theorem aad_long_prefix (n : Nat) (large : 65280 ≤ n) :
    aadLengthBytes n = [0xff, 0xfe] ++ be32 n := by
  have positive : 0 < n := by omega
  simp [aadLengthBytes, Nat.ne_of_gt positive, Nat.not_lt_of_ge large]

theorem aad_prefix_boundary : aadLengthBytes 65279 = [0xfe, 0xff] ∧
    aadLengthBytes 65280 = [0xff, 0xfe, 0, 0, 0xff, 0] := by decide

theorem block_count (xs : List Byte) :
    (toBlocks xs).length = (xs.length + 15) / 16 := by simp [toBlocks]

theorem full_blocks_no_extra (xs : List Byte) (n : Nat) (h : xs.length = 16 * n) :
    (toBlocks xs).length = n := by
  rw [block_count, h]
  omega

theorem empty_aad_no_mac_blocks : toBlocks (aadLengthBytes ([] : List Byte).length ++ []) = [] := by
  rfl

theorem cbc_mac_aad_before_payload (encrypt : Encrypt) (nonce : Nonce)
    (aad plaintext : List Byte) :
    cbcMac encrypt nonce aad plaintext =
      (toBlocks plaintext).foldl (cbcStep encrypt)
        ((toBlocks (aadLengthBytes aad.length ++ aad)).foldl (cbcStep encrypt)
          (encrypt (toBlock (initialBytes nonce (!aad.isEmpty) plaintext.length)))) := by
  simp [cbcMac, List.foldl_append]

theorem counter_header_differs_from_b0 (nonce : Nonce) (present : Bool) (length index : Nat) :
    counterBytes nonce index ≠ initialBytes nonce present length := by
  intro equal
  have first := congrArg List.head? equal
  cases present <;> simp [counterBytes, initialBytes, flags] at first

def decodeBe24 (bytes : List Byte) : Nat :=
  (bytes[0]?.getD 0).toNat * 65536 +
  (bytes[1]?.getD 0).toNat * 256 +
  (bytes[2]?.getD 0).toNat

def decodeBe32 (bytes : List Byte) : Nat :=
  (bytes[0]?.getD 0).toNat * 16777216 + decodeBe24 (bytes.drop 1)

theorem be24_roundtrip (n : Nat) (fits : n < 16777216) :
    decodeBe24 (be24 n) = n := by
  simp [decodeBe24, be24, BitVec.toNat_ofNat]
  omega

theorem aad_long_prefix_decodes (n : Nat) (large : 65280 ≤ n) (fits : n ≤ maxAad) :
    decodeBe32 ((aadLengthBytes n).drop 2) = n := by
  rw [aad_long_prefix n large]
  unfold maxAad at fits
  simp [decodeBe32, decodeBe24, be32, BitVec.toNat_ofNat]
  omega

theorem counter_index_injective (nonce : Nonce) (a b : Nat)
    (aFits : a < 16777216) (bFits : b < 16777216) :
    counterBytes nonce a = counterBytes nonce b → a = b := by
  intro equality
  have width : (([0x02] : List Byte) ++ nonce.toList).length = 13 := by simp
  have tail (index : Nat) : (counterBytes nonce index).drop 13 = be24 index := by
    unfold counterBytes
    rw [← width, List.drop_append_length]
  have drop := congrArg (fun encoded => decodeBe24 (encoded.drop 13)) equality
  simpa only [tail, be24_roundtrip a aFits, be24_roundtrip b bFits] using drop

theorem ccm_payload_index (n i : Nat) (fits : n ≤ maxCcmPayload) (atByte : i < n) :
    1 ≤ payloadIndex i ∧ payloadIndex i ≤ 1048576 := by
  unfold maxCcmPayload at fits
  unfold payloadIndex
  omega

theorem ccm_payload_not_tag_counter (nonce : Nonce) (n i : Nat)
    (fits : n ≤ maxCcmPayload) (atByte : i < n) :
    counterBytes nonce (payloadIndex i) ≠ counterBytes nonce 0 := by
  intro same
  obtain ⟨nonzero, bounded⟩ := ccm_payload_index n i fits atByte
  have collision := counter_index_injective nonce (payloadIndex i) 0
    (by omega) (by decide) same
  omega

private theorem xorAt_length (mask : Nat → Byte) (offset : Nat) (xs : List Byte) :
    (xorAt mask offset xs).length = xs.length := by
  induction xs generalizing offset with
  | nil => rfl
  | cons x xs ih => simp [xorAt, ih]

private theorem xorAt_involutive (mask : Nat → Byte) (offset : Nat) (xs : List Byte) :
    xorAt mask offset (xorAt mask offset xs) = xs := by
  induction xs generalizing offset with
  | nil => rfl
  | cons x xs ih =>
    simp [xorAt, ih, BitVec.xor_assoc]

theorem ccm_ctr_width (encrypt : Encrypt) (nonce : Nonce) (payload : List Byte) :
    (ccmCtr encrypt nonce payload).length = payload.length :=
  xorAt_length (byteMask encrypt nonce) 0 payload

theorem ccm_ctr_involutive (encrypt : Encrypt) (nonce : Nonce) (payload : List Byte) :
    ccmCtr encrypt nonce (ccmCtr encrypt nonce payload) = payload :=
  xorAt_involutive (byteMask encrypt nonce) 0 payload

theorem open_seal_roundtrip (encrypt : Encrypt) (nonce : Nonce) (aad plaintext : List Byte)
    (accept : admissible aad plaintext = true) :
    (sealPacket encrypt nonce aad plaintext).bind (openPacket encrypt nonce aad) = some plaintext := by
  have encrypted : admissible aad (ccmCtr encrypt nonce plaintext) = true := by
    simpa [admissible, ccm_ctr_width] using accept
  simp [sealPacket, openPacket, accept, encrypted, ccm_ctr_involutive]

theorem open_wrong_tag (encrypt : Encrypt) (nonce : Nonce) (aad : List Byte) (packet : Packet)
    (wrong : maskedTag encrypt nonce aad (ccmCtr encrypt nonce packet.body) ≠ packet.tag) :
    openPacket encrypt nonce aad packet = none := by
  by_cases valid : admissible aad packet.body <;> simp [openPacket, valid, wrong]

theorem open_success_full_tag (encrypt : Encrypt) (nonce : Nonce) (aad : List Byte)
    (packet : Packet) (plaintext : List Byte)
    (opened : openPacket encrypt nonce aad packet = some plaintext) :
    ccmCtr encrypt nonce packet.body = plaintext ∧
      maskedTag encrypt nonce aad plaintext = packet.tag := by
  by_cases valid : admissible aad packet.body
  · by_cases sameTag : maskedTag encrypt nonce aad (ccmCtr encrypt nonce packet.body) = packet.tag
    · have exactBytes : ccmCtr encrypt nonce packet.body = plaintext := by
        simpa [openPacket, valid, sameTag] using opened
      exact ⟨exactBytes, by simpa only [exactBytes] using sameTag⟩
    · simp [openPacket, valid, sameTag] at opened
  · simp [openPacket, valid] at opened

theorem oversized_payload_rejected (encrypt : Encrypt) (nonce : Nonce)
    (aad payload : List Byte) (tooLong : maxCcmPayload < payload.length) :
    sealPacket encrypt nonce aad payload = none := by
  simp [sealPacket, admissible, Nat.not_le_of_gt tooLong]

theorem oversized_aad_rejected (encrypt : Encrypt) (nonce : Nonce)
    (aad : List Byte) (packet : Packet) (tooLong : maxAad < aad.length) :
    openPacket encrypt nonce aad packet = none := by
  simp [openPacket, admissible, Nat.not_le_of_gt tooLong]

theorem gcm_96bit_j0_width (nonce : Nonce) : (gcmInitialBytes nonce).length = 16 := by
  simp [gcmInitialBytes]

theorem gcm_single_call_counter_bound (n i : Nat) (fits : n ≤ maxGcmPayload) (atByte : i < n) :
    2 ≤ i / 16 + 2 ∧ i / 16 + 2 < 4294967296 := by
  unfold maxGcmPayload at fits
  omega

theorem gcm_single_call_length_fields (n aad : Nat)
    (dataFits : n ≤ maxGcmPayload) (aadFits : aad ≤ maxAad) :
    n * 8 < 18446744073709551616 ∧ aad * 8 < 18446744073709551616 := by
  unfold maxGcmPayload at dataFits
  unfold maxAad at aadFits
  omega

#print axioms initial_width
#print axioms counter_width
#print axioms aad_empty_prefix
#print axioms aad_short_prefix
#print axioms aad_long_prefix
#print axioms aad_prefix_boundary
#print axioms block_count
#print axioms full_blocks_no_extra
#print axioms empty_aad_no_mac_blocks
#print axioms cbc_mac_aad_before_payload
#print axioms counter_header_differs_from_b0
#print axioms be24_roundtrip
#print axioms aad_long_prefix_decodes
#print axioms counter_index_injective
#print axioms ccm_payload_index
#print axioms ccm_payload_not_tag_counter
#print axioms ccm_ctr_width
#print axioms ccm_ctr_involutive
#print axioms open_seal_roundtrip
#print axioms open_wrong_tag
#print axioms open_success_full_tag
#print axioms oversized_payload_rejected
#print axioms oversized_aad_rejected
#print axioms gcm_96bit_j0_width
#print axioms gcm_single_call_counter_bound
#print axioms gcm_single_call_length_fields

end Abc.AesAeadProfiles
