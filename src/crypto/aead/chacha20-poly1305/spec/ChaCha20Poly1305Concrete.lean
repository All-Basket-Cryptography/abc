import ChaCha20Poly1305Source
import ChaCha20Poly1305PolyProvider
import ChaCha20Poly1305StreamProvider

namespace Abc.Refine.ChaCha20Poly1305.Concrete

open Aeneas.Std (Usize UScalarTy)
open Abc.Extracted.ChaCha20Poly1305 (sourceSeal sourceOpen)
open Abc.Spec.ChaCha20Poly1305.Rfc
open Abc.Refine.ChaCha20Poly1305.StreamProvider
open Abc.Refine.ChaCha20Poly1305.PolyProvider

theorem seal_refines_rfc (platform : System.Platform.numBits = 64)
    (key : Key) (nonce : Nonce) (aad plaintext : List UInt8) :
    sourceSeal sourceStream sourceMac key nonce aad plaintext =
      sealReference sourceBlock key nonce aad plaintext :=
  sourceSeal_refines _ _ _ (sourceStream_refines_x64 platform) sourceMac_refines _ _ _ _

theorem open_refines_rfc (platform : System.Platform.numBits = 64)
    (key : Key) (nonce : Nonce) (aad ciphertext : List UInt8) (tag : Tag) :
    sourceOpen sourceStream sourceMac key nonce aad ciphertext tag =
      openReference sourceBlock key nonce aad ciphertext tag :=
  sourceOpen_refines _ _ _ (sourceStream_refines_x64 platform) sourceMac_refines _ _ _ _ _

theorem open_keeps_rejected_ciphertext (platform : System.Platform.numBits = 64)
    (key : Key) (nonce : Nonce) (aad ciphertext : List UInt8) (tag : Tag)
    (within : ciphertext.length ≤ payloadLimit)
    (wrong : tag ≠ authenticate sourceBlock key nonce aad ciphertext) :
    sourceOpen sourceStream sourceMac key nonce aad ciphertext tag = ⟨.error .authenticationFailed, ciphertext⟩ :=
  sourceOpen_rejects_wrong_tag _ _ _ (sourceStream_refines_x64 platform) sourceMac_refines _ _ _ _ _ within wrong

theorem open_seal_restores_plaintext (platform : System.Platform.numBits = 64)
    (key : Key) (nonce : Nonce) (aad plaintext : List UInt8) (within : plaintext.length ≤ payloadLimit) :
    ∃ tag, (sourceSeal sourceStream sourceMac key nonce aad plaintext).result = .ok tag ∧
      sourceOpen sourceStream sourceMac key nonce aad
        (sourceSeal sourceStream sourceMac key nonce aad plaintext).bytes tag = ⟨.ok (), plaintext⟩ :=
  sourceOpen_seal_roundtrip _ _ _ (sourceStream_refines_x64 platform) sourceMac_refines _ _ _ _ within

/-- At the Rust slice widths, the complete authentication transcript reaches
the extracted Poly1305 finalizer, including both zero pads and both length fields. -/
theorem mac_uses_extracted_finalizer (platform : System.Platform.numBits = 64)
    (key : Key) (nonce : Nonce) (aad ciphertext : List UInt8)
    (aadFits : aad.length ≤ Usize.max) (cipherFits : ciphertext.length ≤ Usize.max) :
    ∃ state,
      ((authenticationChunks aad ciphertext).foldl sourceMac.update
        (sourceMac.start (keyFromBlock sourceBlock key nonce))).actual = some state := by
  have small : 16 ≤ Usize.max := by
    simp only [Usize.max, Usize.numBits, UScalarTy.Usize_numBits_eq, platform]
    decide
  have padded (bytes : List UInt8) : (paddingBytes bytes).length ≤ Usize.max := by
    simp only [paddingBytes, List.length_replicate, padding]
    exact Nat.le_trans (Nat.le_of_lt (Nat.mod_lt _ (by decide))) small
  have footer (bytes : List UInt8) : (littleEndian 8 bytes.length).length ≤ Usize.max := by
    rw [littleEndian_length]
    omega
  have fits (chunk : List UInt8) (member : chunk ∈ authenticationChunks aad ciphertext) :
      chunk.length ≤ Usize.max := by
    simp only [authenticationChunks, List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl
    · exact aadFits
    · exact padded aad
    · exact cipherFits
    · exact padded ciphertext
    · exact footer aad
    · exact footer ciphertext
  have fixed : (keyFromBlock sourceBlock key nonce).length = 32 := by simp [keyFromBlock]
  obtain ⟨state, _, ran, _, _⟩ := source_mac_trace_runs _ _ fixed fits
  exact ⟨state, ran⟩

#print axioms seal_refines_rfc
#print axioms open_refines_rfc
#print axioms open_keeps_rejected_ciphertext
#print axioms open_seal_restores_plaintext
#print axioms mac_uses_extracted_finalizer

end Abc.Refine.ChaCha20Poly1305.Concrete
