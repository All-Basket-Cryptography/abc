import ChaCha20Poly1305Llbc

namespace Abc.Refine.ChaCha20Poly1305

open Abc.Spec.ChaCha20Poly1305.Rfc
open Abc.Extracted.ChaCha20Poly1305

theorem sourceLengthCheck_refines (length : Nat) :
    checkLength length = if length ≤ payloadLimit then .ok () else .error .messageTooLong := by
  have limit : payloadLimit = 274877906880 := rfl
  by_cases fits : length ≤ payloadLimit
  · simp [checkLength, fits, ← limit]
  · simp [checkLength, fits, ← limit, Nat.lt_of_not_ge fits]

theorem sourcePadding_refines (data : List Byte) : padBytes data = paddingBytes data := rfl

theorem sourceLengthBytes_refines (data : List Byte) :
    lengthBytes data = littleEndian 8 data.length := rfl

theorem sourceChunks_refines (aad ciphertext : List Byte) :
    sourceChunks aad ciphertext = authenticationChunks aad ciphertext := by
  simp only [sourceChunks, authenticationChunks, sourcePadding_refines, sourceLengthBytes_refines]

theorem sourceTagDifference_refines (actual expected : Tag) :
    (Abc.Extracted.ChaCha20Poly1305.tagDifference actual expected == 0) =
      fullTagMatches actual expected := rfl

theorem sourceTagCheck_refines (actual expected : Tag) :
    Abc.Extracted.ChaCha20Poly1305.tagDifference actual expected = 0 ↔ actual = expected := by
  rw [← fullTagMatches_iff actual expected, ← sourceTagDifference_refines]
  simp only [beq_iff_eq]

theorem sourceAuthenticate_calls (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) :
    sourceAuthenticate stream mac key nonce aad ciphertext =
      authenticateWithApis stream mac key nonce aad ciphertext := by
  simp only [sourceAuthenticate, authenticateWithApis, authenticateVia, sourceChunks_refines]

theorem sourceSeal_calls (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad data : List Byte) :
    sourceSeal stream mac key nonce aad data = sealWithApis stream mac key nonce aad data := by
  by_cases fits : data.length ≤ payloadLimit <;>
    simp only [sourceSeal, sealWithApis, sourceLengthCheck_refines, fits, if_true, if_false,
      sourceAuthenticate_calls] <;> rfl

theorem sourceOpen_calls (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad data : List Byte) (tag : Tag) :
    sourceOpen stream mac key nonce aad data tag = openWithApis stream mac key nonce aad data tag := by
  by_cases fits : data.length ≤ payloadLimit
  · simp only [sourceOpen, openWithApis, sourceLengthCheck_refines, if_pos fits, sourceAuthenticate_calls]
    cases authenticateWithApis stream mac key nonce aad data with
    | none => rfl
    | some actual =>
      simp only [← sourceTagDifference_refines, beq_iff_eq] <;> rfl
  · simp [sourceOpen, openWithApis, sourceLengthCheck_refines, fits]

theorem sourceAuthenticate_refines (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) :
    sourceAuthenticate stream mac key nonce aad ciphertext = some (authenticate block key nonce aad ciphertext) := by
  rw [sourceAuthenticate_calls]
  exact authenticateWithApis_refines stream mac block streamSound macSound key nonce aad ciphertext

theorem sourceSeal_refines (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad plaintext : List Byte) :
    sourceSeal stream mac key nonce aad plaintext = sealReference block key nonce aad plaintext := by
  rw [sourceSeal_calls]
  exact sealWithApis_refines stream mac block streamSound macSound key nonce aad plaintext

theorem sourceOpen_refines (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) (tag : Tag) :
    sourceOpen stream mac key nonce aad ciphertext tag = openReference block key nonce aad ciphertext tag := by
  rw [sourceOpen_calls]
  exact openWithApis_refines stream mac block streamSound macSound key nonce aad ciphertext tag

theorem sourceSeal_overlength (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad plaintext : List Byte) (tooLong : payloadLimit < plaintext.length) :
    sourceSeal stream mac key nonce aad plaintext = ⟨.error .messageTooLong, plaintext⟩ := by
  simp [sourceSeal, sourceLengthCheck_refines, Nat.not_le.mpr tooLong]

theorem sourceOpen_overlength (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) (tag : Tag) (tooLong : payloadLimit < ciphertext.length) :
    sourceOpen stream mac key nonce aad ciphertext tag = ⟨.error .messageTooLong, ciphertext⟩ := by
  simp [sourceOpen, sourceLengthCheck_refines, Nat.not_le.mpr tooLong]

/-- For modeled provider declines, the provider contract describes a read-only
failure. The rejected-tag branch proceeds without a payload provider call. -/
theorem sourceOpen_error_preserves_bytes (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) (tag : Tag) (error : Error)
    (failed : (sourceOpen stream mac key nonce aad ciphertext tag).result = .error error) :
    (sourceOpen stream mac key nonce aad ciphertext tag).bytes = ciphertext := by
  simp only [sourceOpen_calls] at failed ⊢
  exact openWithApis_error_preserves_bytes stream mac key nonce aad ciphertext tag error failed

theorem sourceOpen_rejects_wrong_tag (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) (tag : Tag) (admitted : ciphertext.length ≤ payloadLimit)
    (wrong : tag ≠ authenticate block key nonce aad ciphertext) :
    sourceOpen stream mac key nonce aad ciphertext tag = ⟨.error .authenticationFailed, ciphertext⟩ := by
  rw [sourceOpen_refines _ _ _ streamSound macSound]
  exact open_rejects_wrong_tag block key nonce aad ciphertext tag admitted wrong

/-- Under the successful provider contracts, counter-zero key generation cannot
fail after seal has transformed the payload. -/
theorem sourceSeal_error_preserves_bytes (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad plaintext : List Byte) (error : Error)
    (failed : (sourceSeal stream mac key nonce aad plaintext).result = .error error) :
    (sourceSeal stream mac key nonce aad plaintext).bytes = plaintext := by
  simp only [sourceSeal_refines _ _ _ streamSound macSound] at failed ⊢
  by_cases fits : plaintext.length ≤ payloadLimit
  · simp [sealReference, fits] at failed
  · simp [sealReference, fits]

theorem sourceSeal_buffer_length (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad plaintext : List Byte) :
    (sourceSeal stream mac key nonce aad plaintext).bytes.length = plaintext.length := by
  rw [sourceSeal_refines _ _ _ streamSound macSound]
  by_cases fits : plaintext.length ≤ payloadLimit <;> simp [sealReference, fits, xorWithBlocks]

theorem sourceOpen_buffer_length (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) (tag : Tag) :
    (sourceOpen stream mac key nonce aad ciphertext tag).bytes.length = ciphertext.length := by
  rw [sourceOpen_refines _ _ _ streamSound macSound]
  by_cases fits : ciphertext.length ≤ payloadLimit
  · by_cases valid : authenticate block key nonce aad ciphertext = tag <;>
      simp [openReference, fits, valid, xorWithBlocks]
  · simp [openReference, fits]

theorem sourceOpen_seal_roundtrip (stream : StreamApi) (mac : MacApi) (block : BlockFunction)
    (streamSound : stream.Refines block) (macSound : mac.Refines) (key : Key) (nonce : Nonce)
    (aad plaintext : List Byte) (admitted : plaintext.length ≤ payloadLimit) :
    ∃ tag, (sourceSeal stream mac key nonce aad plaintext).result = .ok tag ∧
      sourceOpen stream mac key nonce aad (sourceSeal stream mac key nonce aad plaintext).bytes tag =
        ⟨.ok (), plaintext⟩ := by
  simp only [sourceSeal_calls, sourceOpen_calls]
  exact openWithApis_sealWithApis_roundtrip stream mac block streamSound macSound key nonce aad plaintext admitted

#print axioms sourceLengthCheck_refines
#print axioms sourcePadding_refines
#print axioms sourceLengthBytes_refines
#print axioms sourceChunks_refines
#print axioms sourceTagDifference_refines
#print axioms sourceTagCheck_refines
#print axioms sourceAuthenticate_calls
#print axioms sourceSeal_calls
#print axioms sourceOpen_calls
#print axioms sourceAuthenticate_refines
#print axioms sourceSeal_refines
#print axioms sourceOpen_refines
#print axioms sourceSeal_overlength
#print axioms sourceOpen_overlength
#print axioms sourceOpen_error_preserves_bytes
#print axioms sourceOpen_rejects_wrong_tag
#print axioms sourceSeal_error_preserves_bytes
#print axioms sourceSeal_buffer_length
#print axioms sourceOpen_buffer_length
#print axioms sourceOpen_seal_roundtrip

end Abc.Refine.ChaCha20Poly1305
