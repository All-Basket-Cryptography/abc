import ChaCha20Stream
import ChaCha20Poly1305Rfc

namespace Abc.Spec.XChaCha

open Abc.Spec.ChaCha20
open Abc.Spec.ChaCha20Poly1305

private def constants : Vector Word 4 := #v[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]

private def wordLE {words : Nat} (bytes : Bytes (4 * words)) (i : Fin words) : Word :=
  loadLe (bytes ⟨4 * i.val, by omega⟩) (bytes ⟨4 * i.val + 1, by omega⟩)
    (bytes ⟨4 * i.val + 2, by omega⟩) (bytes ⟨4 * i.val + 3, by omega⟩)

/-- The HChaCha state has constants, key words, and all four prefix words. -/
def initial (key : Bytes 32) (nonceHead : Bytes 16) : State := fun lane =>
  if small : lane.val < 4 then constants[lane.val]
  else if middle : lane.val < 12 then wordLE (words := 8) key ⟨lane.val - 4, by omega⟩
  else wordLE (words := 4) nonceHead ⟨lane.val - 12, by omega⟩

theorem initial_key_layout (key : Bytes 32) (nonceHead : Bytes 16) (lane : Fin 8) :
    initial key nonceHead ⟨4 + lane.val, by omega⟩ = wordLE key lane := by
  have upper : 4 + lane.val < 12 := by omega
  have lower : ¬ 4 + lane.val < 4 := by omega
  simp [initial, lower, upper, Nat.add_sub_cancel_left]

theorem initial_nonce_layout (key : Bytes 32) (nonceHead : Bytes 16) (lane : Fin 4) :
    initial key nonceHead ⟨12 + lane.val, by omega⟩ = wordLE nonceHead lane := by
  have upper : ¬ 12 + lane.val < 12 := by omega
  have lower : ¬ 12 + lane.val < 4 := by omega
  simp [initial, lower, upper, Nat.add_sub_cancel_left]

private def vectorStep (state : Vector Word 16) (a b c d : Fin 16) : Vector Word 16 :=
  let w := quarterRound ⟨state[a.val], state[b.val], state[c.val], state[d.val]⟩
  (((state.set d.val w.d).set c.val w.c).set b.val w.b).set a.val w.a

set_option maxHeartbeats 1000000 in
private theorem vectorStep_get (state : Vector Word 16) (a b c d i : Fin 16) :
    (vectorStep state a b c d)[i.val] = quarterRoundAt (fun j => state[j.val]) a b c d i := by
  simp only [vectorStep, quarterRoundAt, Fin.ext_iff]
  rw [Vector.getElem_set, Vector.getElem_set, Vector.getElem_set, Vector.getElem_set]
  by_cases ha : i.val = a.val
  · rw [if_pos ha.symm, if_pos ha]
  rw [if_neg (Ne.symm ha), if_neg ha]
  by_cases hb : i.val = b.val
  · rw [if_pos hb.symm, if_pos hb]
  rw [if_neg (Ne.symm hb), if_neg hb]
  by_cases hc : i.val = c.val
  · rw [if_pos hc.symm, if_pos hc]
  rw [if_neg (Ne.symm hc), if_neg hc]
  by_cases hd : i.val = d.val
  · rw [if_pos hd.symm, if_pos hd]
  rw [if_neg (Ne.symm hd), if_neg hd]

private def vectorDouble (state : Vector Word 16) : Vector Word 16 :=
  let s1 := vectorStep state 0 4 8 12
  let s2 := vectorStep s1 1 5 9 13
  let s3 := vectorStep s2 2 6 10 14
  let s4 := vectorStep s3 3 7 11 15
  let s5 := vectorStep s4 0 5 10 15
  let s6 := vectorStep s5 1 6 11 12
  let s7 := vectorStep s6 2 7 8 13
  vectorStep s7 3 4 9 14

private theorem vectorDouble_get (state : Vector Word 16) (i : Fin 16) :
    (vectorDouble state)[i.val] = doubleRound (fun j => state[j.val]) i := by
  simp only [vectorDouble, doubleRound, vectorStep_get]

private def vectorRounds : Nat → Vector Word 16 → Vector Word 16
  | 0, state => state
  | n + 1, state => vectorRounds n (vectorDouble state)

theorem vectorRounds_refines (n : Nat) (state : Vector Word 16) :
    (fun i : Fin 16 => (vectorRounds n state)[i.val]) = repeatDouble n (fun j => state[j.val]) := by
  induction n generalizing state with
  | zero => rfl
  | succ n ih =>
    have columnsAndDiagonals : (fun i : Fin 16 => (vectorDouble state)[i.val]) =
        doubleRound (fun i => state[i.val]) := funext (vectorDouble_get state)
    simpa only [vectorRounds, repeatDouble, columnsAndDiagonals] using ih (vectorDouble state)

private def subkeyLane (lane : Fin 8) : Fin 16 :=
  if lane.val < 4 then ⟨lane.val, by omega⟩ else ⟨lane.val + 8, by omega⟩

theorem selected_lanes : List.ofFn subkeyLane = [0, 1, 2, 3, 12, 13, 14, 15] := by decide

private def serializeKey (state : State) : Bytes 32 := fun byte =>
  (state (subkeyLane ⟨byte.val / 4, by omega⟩)).extractLsb' (8 * (byte.val % 4)) 8

private def roundPairs : Nat := 10

/-- Serialize outer lanes after 10 double rounds without ChaCha20 feed-forward. -/
def hchacha (key : Bytes 32) (nonceHead : Bytes 16) : Bytes 32 :=
  serializeKey (repeatDouble roundPairs (initial key nonceHead))

private def executable (key : Bytes 32) (nonceHead : Bytes 16) : Bytes 32 :=
  let state := vectorRounds roundPairs (Vector.ofFn (initial key nonceHead))
  serializeKey (fun i => state[i.val])

theorem executable_refines (key : Bytes 32) (nonceHead : Bytes 16) :
    executable key nonceHead = hchacha key nonceHead := by
  change serializeKey (fun i : Fin 16 => (vectorRounds roundPairs (Vector.ofFn (initial key nonceHead)))[i.val]) = _
  rw [vectorRounds_refines]
  simp only [Vector.getElem_ofFn, hchacha]

private def samplePrefix : Vector Byte 16 := #v[0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27]

set_option maxRecDepth 4096 in
set_option maxHeartbeats 3000000 in
theorem published_subkey :
    List.ofFn (hchacha (fun i => BitVec.ofNat 8 i.val) (fun i => samplePrefix[i])) =
      [0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d, 0x73,
       0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc] := by
  rw [← executable_refines]
  decide +kernel

def noncePrefix (nonce : Bytes 24) : Bytes 16 := fun i => nonce ⟨i.val, by omega⟩

def ietfNonce (nonce : Bytes 24) : Bytes 12 := fun i =>
  if i.val < 4 then 0 else nonce ⟨12 + i.val, by omega⟩

theorem ietf_nonce_prefix (nonce : Bytes 24) (i : Fin 4) :
    ietfNonce nonce ⟨i.val, by omega⟩ = 0 := by simp [ietfNonce, i.isLt]

theorem ietf_nonce_suffix (nonce : Bytes 24) (i : Fin 8) :
    ietfNonce nonce ⟨4 + i.val, by omega⟩ = nonce ⟨16 + i.val, by omega⟩ := by
  have low : ¬ 4 + i.val < 4 := by omega
  simp [ietfNonce, low, ← Nat.add_assoc]

theorem nonce_tail_does_not_change_derived_key (key : Bytes 32) (left right : Bytes 24)
    (same : ∀ i : Fin 16, noncePrefix left i = noncePrefix right i) :
    hchacha key (noncePrefix left) = hchacha key (noncePrefix right) := by
  rw [funext same]

def inputLimit : Nat := 2^31 - 1
def plaintextLimit : Nat := inputLimit - 16

def streamAccepted (counter : Word) (length : Nat) : Prop :=
  length ≤ inputLimit ∧ admissible counter.toNat length

local instance (counter : Word) (length : Nat) : Decidable (streamAccepted counter length) :=
  inferInstanceAs (Decidable (length ≤ inputLimit ∧ blockCount length ≤ counterDomain - counter.toNat))

def rawXor (key : Bytes 32) (nonce : Bytes 24) (counter : Word)
    {length : Nat} (input : Bytes length) : Option (Bytes length) :=
  if streamAccepted counter length then
    some (streamTransform (hchacha key (noncePrefix nonce)) (ietfNonce nonce) counter input).2
  else none

theorem stream_counter_never_wraps (counter : Word) {length : Nat}
    (valid : streamAccepted counter length) (i : Fin length) :
    counter.toNat + i.val / 64 < 2^32 := stream_counter_in_range counter valid.2 i

theorem final_counter_capacity (length : Nat) : streamAccepted 0xffffffff length ↔ length ≤ 64 := by
  have domain : (0xffffffff : Word).toNat = counterDomain - 1 := by decide
  have enough : 64 ≤ inputLimit := by decide
  simp only [streamAccepted, domain, last_counter_only_one_block]
  omega

theorem raw_xor_twice (key : Bytes 32) (nonce : Bytes 24) (counter : Word)
    {length : Nat} (input : Bytes length) (valid : streamAccepted counter length) :
    (rawXor key nonce counter input).bind (rawXor key nonce counter) = some input := by
  have restored := congrArg Prod.snd (stream_involution (hchacha key (noncePrefix nonce))
    (ietfNonce nonce) counter input valid.2)
  simp [rawXor, valid, restored]

theorem raw_rejects_exhaustion (key : Bytes 32) (nonce : Bytes 24) (counter : Word)
    {length : Nat} (input : Bytes length) (exhausted : ¬ admissible counter.toNat length) :
    rawXor key nonce counter input = none := by simp [rawXor, streamAccepted, exhausted]

private def derivedRfcKey (key : Bytes 32) (nonce : Bytes 24) : Rfc.Key :=
  Vector.ofFn (fun i => UInt8.ofNat ((hchacha key (noncePrefix nonce)) i).toNat)

private def derivedRfcNonce (nonce : Bytes 24) : Rfc.Nonce :=
  Vector.ofFn (fun i => UInt8.ofNat ((ietfNonce nonce) i).toNat)

/-- Use the concrete RFC 8439 ChaCha20 block function in its AEAD model. -/
private def rfcBlock : Rfc.BlockFunction := fun key nonce counter =>
  Vector.ofFn (fun i => UInt8.ofNat ((blockBytes (fun j => BitVec.ofNat 8 key[j].toNat)
    (fun j => BitVec.ofNat 8 nonce[j].toNat) (BitVec.ofNat 32 counter)) i).toNat)

theorem api_packet_fits (length : Nat) (fits : length ≤ plaintextLimit) : length + 16 ≤ inputLimit := by
  unfold plaintextLimit at fits
  have enough : 16 ≤ inputLimit := by decide
  omega

theorem api_aead_lengths_fit_rfc (aad length : Nat) (aadFits : aad ≤ inputLimit)
    (payloadFits : length ≤ plaintextLimit) : aad < 2^64 ∧ length ≤ Rfc.payloadLimit := by
  unfold plaintextLimit at payloadFits
  unfold inputLimit Rfc.payloadLimit at *
  omega

/-- Detached RFC result at a derived key and nonce, behind the one-shot guards. -/
def sealProfile (key : Bytes 32) (nonce : Bytes 24) (aad plaintext : List UInt8) : Option (List UInt8 × Rfc.Tag) :=
  if aad.length ≤ inputLimit ∧ plaintext.length ≤ plaintextLimit then
    let sealed := Rfc.sealReference rfcBlock (derivedRfcKey key nonce) (derivedRfcNonce nonce) aad plaintext
    match sealed.result with
    | .ok tag => some (sealed.bytes, tag)
    | .error _ => none
  else none

def openAuthenticated (key : Bytes 32) (nonce : Bytes 24) (aad ciphertext : List UInt8)
    (tag : Rfc.Tag) : Option (List UInt8) :=
  if aad.length ≤ inputLimit ∧ ciphertext.length ≤ plaintextLimit then
    let opened := Rfc.openReference rfcBlock (derivedRfcKey key nonce) (derivedRfcNonce nonce) aad ciphertext tag
    match opened.result with
    | .ok () => some opened.bytes
    | .error _ => none
  else none

theorem seal_open_roundtrip (key : Bytes 32) (nonce : Bytes 24) (aad plaintext : List UInt8)
    (aadFits : aad.length ≤ inputLimit) (payloadFits : plaintext.length ≤ plaintextLimit) :
    ∃ ciphertext tag, sealProfile key nonce aad plaintext = some (ciphertext, tag) ∧
      openAuthenticated key nonce aad ciphertext tag = some plaintext ∧ ciphertext.length = plaintext.length := by
  have admitted := (api_aead_lengths_fit_rfc aad.length plaintext.length aadFits payloadFits).2
  obtain ⟨tag, sealed, opened⟩ := Rfc.open_seal_roundtrip rfcBlock
    (derivedRfcKey key nonce) (derivedRfcNonce nonce) aad plaintext admitted
  let outcome := Rfc.sealReference rfcBlock (derivedRfcKey key nonce) (derivedRfcNonce nonce) aad plaintext
  have size : outcome.bytes.length = plaintext.length := by simp [outcome, Rfc.sealReference, admitted]
  have payloadCipher : outcome.bytes.length ≤ plaintextLimit := by simpa only [size] using payloadFits
  refine ⟨outcome.bytes, tag, ?_, ?_, size⟩
  · simp [sealProfile, aadFits, payloadFits, sealed, outcome]
  · simp [openAuthenticated, aadFits, payloadCipher, outcome, opened]

theorem wrong_tag_releases_nothing (key : Bytes 32) (nonce : Bytes 24) (aad ciphertext : List UInt8)
    (tag : Rfc.Tag) (wrong : tag ≠ Rfc.authenticate rfcBlock (derivedRfcKey key nonce)
      (derivedRfcNonce nonce) aad ciphertext) : openAuthenticated key nonce aad ciphertext tag = none := by
  by_cases limits : aad.length ≤ inputLimit ∧ ciphertext.length ≤ plaintextLimit
  · have admitted := (api_aead_lengths_fit_rfc aad.length ciphertext.length limits.1 limits.2).2
    simp [openAuthenticated, limits, Rfc.open_rejects_wrong_tag _ _ _ _ _ _ admitted wrong]
  · simp [openAuthenticated, limits]

private def parsePacket (packet : List UInt8) : Option (List UInt8 × Rfc.Tag) :=
  if fits : 16 ≤ packet.length then
    let length := packet.length - 16
    let tag := (packet.drop length).toArray
    some (packet.take length, ⟨tag, by simp [tag, length]; omega⟩)
  else none

theorem split_appended_tag (ciphertext : List UInt8) (tag : Rfc.Tag) :
    parsePacket (ciphertext ++ tag.toList) = some (ciphertext, tag) := by
  simp [parsePacket, Vector.toArray_toList]

def sealCombined (key : Bytes 32) (nonce : Bytes 24) (aad plaintext : List UInt8) : Option (List UInt8) :=
  (sealProfile key nonce aad plaintext).map (fun (ciphertext, tag) => ciphertext ++ tag.toList)

def openCombined (key : Bytes 32) (nonce : Bytes 24) (aad packet : List UInt8) : Option (List UInt8) :=
  if packet.length ≤ inputLimit then
    (parsePacket packet).bind (fun (ciphertext, tag) => openAuthenticated key nonce aad ciphertext tag)
  else none

theorem combined_roundtrip (key : Bytes 32) (nonce : Bytes 24) (aad plaintext : List UInt8)
    (aadFits : aad.length ≤ inputLimit) (payloadFits : plaintext.length ≤ plaintextLimit) :
    (sealCombined key nonce aad plaintext).bind (openCombined key nonce aad) = some plaintext := by
  obtain ⟨ciphertext, tag, sealed, opened, sameLength⟩ :=
    seal_open_roundtrip key nonce aad plaintext aadFits payloadFits
  have fits : ciphertext.length + 16 ≤ inputLimit := by
    simpa [sameLength] using api_packet_fits plaintext.length payloadFits
  simp [sealCombined, sealed, openCombined, fits, split_appended_tag, opened]

theorem combined_wrong_tag_releases_nothing (key : Bytes 32) (nonce : Bytes 24) (aad ciphertext : List UInt8)
    (tag : Rfc.Tag) (wrong : tag ≠ Rfc.authenticate rfcBlock (derivedRfcKey key nonce)
      (derivedRfcNonce nonce) aad ciphertext) : openCombined key nonce aad (ciphertext ++ tag.toList) = none := by
  by_cases fits : ciphertext.length + 16 ≤ inputLimit
  · simp [openCombined, fits, split_appended_tag, wrong_tag_releases_nothing _ _ _ _ _ wrong]
  · simp [openCombined, fits]

theorem combined_rejects_short_packet (key : Bytes 32) (nonce : Bytes 24) (aad packet : List UInt8)
    (short : packet.length < 16) : openCombined key nonce aad packet = none := by
  have malformed : ¬ 16 ≤ packet.length := by omega
  simp [openCombined, parsePacket, malformed]

#print axioms initial_key_layout
#print axioms initial_nonce_layout
#print axioms selected_lanes
#print axioms vectorRounds_refines
#print axioms executable_refines
#print axioms published_subkey
#print axioms ietf_nonce_prefix
#print axioms ietf_nonce_suffix
#print axioms nonce_tail_does_not_change_derived_key
#print axioms stream_counter_never_wraps
#print axioms final_counter_capacity
#print axioms raw_xor_twice
#print axioms raw_rejects_exhaustion
#print axioms api_packet_fits
#print axioms api_aead_lengths_fit_rfc
#print axioms seal_open_roundtrip
#print axioms wrong_tag_releases_nothing
#print axioms split_appended_tag
#print axioms combined_roundtrip
#print axioms combined_wrong_tag_releases_nothing
#print axioms combined_rejects_short_packet

end Abc.Spec.XChaCha
