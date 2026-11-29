import AesCts
import Aes256GcmComposition

namespace Abc.Spec.AesModeExtensions

open AesStorageModes (BlockCipher)
open AesModeInstantiation (Variant Key)
open AesPrimitive (State Schedule pack unpack interiorKeys)

open Abc.Spec.Aes256Gcm

abbrev Nonce := Composition.Nonce
abbrev Tag := Composition.Tag

-- SP 800-38D, §5.2.1 and §7.1. All input is associated data.
def gmac (encrypt : BlockCipher) (nonce : Nonce) (input : Bytes) : Option Tag :=
  if input.length ≤ Composition.aadLimit then some (Composition.authenticate encrypt nonce input []) else none

def gmacVerify (encrypt : BlockCipher) (nonce : Nonce) (input : Bytes) (tag : Tag) : Bool :=
  match gmac encrypt nonce input with
  | none => false
  | some expected => Composition.fullTagMatches expected tag

theorem gmac_transcript (input : Bytes) :
    Composition.transcript input [] =
      Composition.padded input ++ Composition.bigEndian 8 (8 * input.length) ++ Composition.bigEndian 8 0 := by
  simp [Composition.transcript, Composition.padded, Composition.padding, Composition.lengthBytes, List.append_assoc]

theorem gmac_tag_equation (encrypt : BlockCipher) (nonce : Nonce) (input : Bytes)
    (admitted : input.length ≤ Composition.aadLimit) :
    gmac encrypt nonce input = some (Composition.asTag
      (Composition.ghash (encrypt 0)
        (Composition.padded input ++ Composition.bigEndian 8 (8 * input.length) ++ Composition.bigEndian 8 0)
      ^^^ encrypt (Composition.counterBlock nonce 1))) := by
  simp [gmac, admitted, Composition.authenticate, gmac_transcript]

theorem gmac_matches_gcm (encrypt : Composition.Encrypt) (key : Composition.Key) (nonce : Nonce) (input : Bytes) :
    Composition.sealReference encrypt key nonce input [] = match gmac (encrypt key) nonce input with
      | none => ⟨.error .associatedDataTooLong, []⟩
      | some tag => ⟨.ok tag, []⟩ := by
  have empty : Composition.gctr (encrypt key) nonce 2 [] = [] :=
    List.eq_nil_of_length_eq_zero (Composition.gctr_length _ _ _ _)
  by_cases admitted : input.length ≤ Composition.aadLimit
  · simp [gmac, Composition.sealReference, admitted, Nat.not_lt.mpr admitted, empty]
  · simp [gmac, Composition.sealReference, admitted, Nat.lt_of_not_ge admitted]

theorem gmac_verify_exact (encrypt : BlockCipher) (nonce : Nonce) (input : Bytes) (tag : Tag) :
    gmacVerify encrypt nonce input tag = true ↔ gmac encrypt nonce input = some tag := by
  cases computed : gmac encrypt nonce input with
  | none => simp [gmacVerify, computed]
  | some expected => simp [gmacVerify, computed, Composition.fullTagMatches_iff]

theorem gmac_verify_wrong_tag (encrypt : BlockCipher) (nonce : Nonce) (input : Bytes)
    (expected candidate : Tag) (computed : gmac encrypt nonce input = some expected)
    (wrong : candidate ≠ expected) :
    gmacVerify encrypt nonce input candidate = false := by
  have rejects : ¬ gmacVerify encrypt nonce input candidate = true := by
    intro accepts
    have found := (gmac_verify_exact encrypt nonce input candidate).mp accepts
    exact wrong (Option.some.inj (found.symm.trans computed))
  simpa using rejects

-- The finite tables are generated once from the algebraic substitution.
-- These evaluators are only for public vectors and Lean-level conformance.
private def forwardTable : Vector Byte 256 :=
  Vector.ofFn fun i => Aes256.sbox (BitVec.ofNat 8 i.val)

private def inverseTable : Vector Byte 256 :=
  Vector.ofFn fun i => Aes256.inverseSbox (BitVec.ofNat 8 i.val)

private def forwardBytes (state : State) : State :=
  fun column row => forwardTable[(state column row).toNat]'((state column row).toFin.isLt)

private def inverseBytes (state : State) : State :=
  fun column row => inverseTable[(state column row).toNat]'((state column row).toFin.isLt)

private theorem forward_bytes_refine (state : State) :
    forwardBytes state = Aes256.Block.subBytes state := by
  funext column row
  simp [forwardBytes, forwardTable, Aes256.Block.subBytes]

private theorem inverse_bytes_refine (state : State) :
    inverseBytes state = Aes256.Block.inverseSubBytes state := by
  funext column row
  simp [inverseBytes, inverseTable, Aes256.Block.inverseSubBytes]

private def checkedEncrypt (variant : Variant) (keys : Schedule variant) (block : Block) : Block :=
  let initial := pack (Aes256.Block.addRoundKey (keys ⟨0, Nat.zero_lt_succ _⟩) (unpack block))
  let interior := (interiorKeys variant keys).foldl (fun block key =>
    pack (Aes256.Block.addRoundKey key (Aes256.Block.mixColumns
      (Aes256.Block.shiftRows (forwardBytes (unpack block)))))) initial
  pack (Aes256.Block.addRoundKey (keys ⟨variant.rounds, Nat.lt_succ_self _⟩)
    (Aes256.Block.shiftRows (forwardBytes (unpack interior))))

private def checkedDecrypt (variant : Variant) (keys : Schedule variant) (block : Block) : Block :=
  let final := pack (inverseBytes (Aes256.Block.inverseShiftRows
    (Aes256.Block.addRoundKey (keys ⟨variant.rounds, Nat.lt_succ_self _⟩) (unpack block))))
  let interior := (interiorKeys variant keys).foldr (fun key block =>
    pack (inverseBytes (Aes256.Block.inverseShiftRows (Aes256.Block.inverseMixColumns
      (Aes256.Block.addRoundKey key (unpack block)))))) final
  pack (Aes256.Block.addRoundKey (keys ⟨0, Nat.zero_lt_succ _⟩) (unpack interior))

private theorem checked_encrypt_refines (variant : Variant) (keys : Schedule variant) (block : Block) :
    checkedEncrypt variant keys block = AesPrimitive.evalEncrypt variant keys block := by
  simp only [checkedEncrypt, AesPrimitive.evalEncrypt, Aes256.Block.encryptRound,
    Aes256.Block.encryptFinal, forward_bytes_refine]

private theorem checked_decrypt_refines (variant : Variant) (keys : Schedule variant) (block : Block) :
    checkedDecrypt variant keys block = AesPrimitive.evalDecrypt variant keys block := by
  simp only [checkedDecrypt, AesPrimitive.evalDecrypt, Aes256.Block.decryptRound,
    Aes256.Block.decryptFinal, inverse_bytes_refine]

def evalEncrypt (variant : Variant) (key : Key variant) : BlockCipher :=
  checkedEncrypt variant (AesPrimitive.evalSchedule variant key)

def evalDecrypt (variant : Variant) (key : Key variant) : BlockCipher :=
  checkedDecrypt variant (AesPrimitive.evalSchedule variant key)

theorem eval_encrypt_refines (variant : Variant) (key : Key variant) (input : Block) :
    evalEncrypt variant key input = AesModeInstantiation.encrypt variant key input := by
  simp [evalEncrypt, checked_encrypt_refines, AesModeInstantiation.encrypt, AesPrimitive.evalEncrypt_refines,
    AesPrimitive.evalSchedule_refines]

theorem eval_decrypt_refines (variant : Variant) (key : Key variant) (input : Block) :
    evalDecrypt variant key input = AesModeInstantiation.decrypt variant key input := by
  simp [evalDecrypt, checked_decrypt_refines, AesModeInstantiation.decrypt, AesPrimitive.evalDecrypt_refines,
    AesPrimitive.evalSchedule_refines]

theorem eval_aes_inverse (variant : Variant) (key : Key variant) (input : Block) :
    evalDecrypt variant key (evalEncrypt variant key input) = input := by
  simp only [eval_encrypt_refines, eval_decrypt_refines, AesModeInstantiation.decrypt_encrypt]

theorem concrete_cfb8_roundtrip (variant : Variant) (key : Key variant)
    (iv : Block) (input : Bytes) :
    cfb8Open (evalEncrypt variant key) iv (cfb8Seal (evalEncrypt variant key) iv input) = input :=
  cfb8_open_seal _ _ _

theorem concrete_cfb128_roundtrip (variant : Variant) (key : Key variant)
    (iv : Block) (input : List Block) :
    cfb128Open (evalEncrypt variant key) iv (cfb128Seal (evalEncrypt variant key) iv input) = input :=
  cfb128_open_seal _ _ _

theorem concrete_ofb_roundtrip (variant : Variant) (key : Key variant)
    (iv : Block) (input : List Bytes) (sized : ∀ segment ∈ input, segment.length ≤ 16) :
    ofbCrypt (evalEncrypt variant key) iv (ofbCrypt (evalEncrypt variant key) iv input) = input :=
  ofb_roundtrip _ _ _ sized

-- The keyed block function, including all three AES key widths, is the
-- only part that changes when GCM is specialized to GMAC.
theorem concrete_gmac_matches_gcm (variant : Variant) (key : Key variant)
    (nonce : Nonce) (input : Bytes) :
    Composition.sealReference (fun _ => AesModeInstantiation.encrypt variant key) 0 nonce input [] =
      match gmac (evalEncrypt variant key) nonce input with
      | none => ⟨.error .associatedDataTooLong, []⟩
      | some tag => ⟨.ok tag, []⟩ := by
  rw [gmac_matches_gcm]
  have block : evalEncrypt variant key = AesModeInstantiation.encrypt variant key :=
    funext (eval_encrypt_refines variant key)
  rw [block]

theorem concrete_cts_open_seal (variant : Variant) (key : Key variant) (mode : CtsOrder)
    (iv : Block) (preceding : List Block) (full : Block) (tail : Bytes) (fits : tail.length ≤ 16) :
    let packet := ctsSealPacket mode (evalEncrypt variant key) iv preceding full tail
    ctsOpenPacket mode (evalDecrypt variant key) iv tail.length packet.1 packet.2 =
      (preceding, full, tail) :=
  cts_open_seal mode _ _ (eval_aes_inverse variant key) iv preceding full tail fits

#print axioms gmac_transcript
#print axioms gmac_tag_equation
#print axioms gmac_matches_gcm
#print axioms gmac_verify_exact
#print axioms gmac_verify_wrong_tag
#print axioms eval_encrypt_refines
#print axioms eval_decrypt_refines
#print axioms eval_aes_inverse
#print axioms concrete_cfb8_roundtrip
#print axioms concrete_cfb128_roundtrip
#print axioms concrete_ofb_roundtrip
#print axioms concrete_gmac_matches_gcm
#print axioms concrete_cts_open_seal

end Abc.Spec.AesModeExtensions
