"""Emit Lean only after matching the complete portable AEAD LLBC trace."""

from .llbc import AeadCrate, check_authenticate, check_public, payload_limit


MODEL = """import ChaCha20Poly1305Rfc

namespace Abc.Extracted.ChaCha20Poly1305

open Abc.Spec.ChaCha20Poly1305.Rfc (Byte Key Nonce Tag Error Outcome StreamApi MacApi littleEndian)

def checkLength (length : Nat) : Except Error Unit :=
  if length > {limit} then .error .messageTooLong else .ok ()

def padBytes (input : List Byte) : List Byte :=
  List.replicate ((16 - input.length % 16) % 16) 0

def lengthBytes (input : List Byte) : List Byte := littleEndian 8 input.length

def sourceChunks (aad ciphertext : List Byte) : List (List Byte) :=
  [aad, padBytes aad, ciphertext, padBytes ciphertext, lengthBytes aad, lengthBytes ciphertext]

def tagDifference (actual expected : Tag) : Byte :=
  (List.zipWith (· ^^^ ·) actual.toList expected.toList).foldl (· ||| ·) 0

def sourceAuthenticate (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) : Option Tag :=
  (stream.apply key nonce 0 (List.replicate 32 0)).map (fun polyKey =>
    mac.finish ((sourceChunks aad ciphertext).foldl mac.update (mac.start polyKey)))

def sourceSeal (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad plaintext : List Byte) : Outcome Tag :=
  match checkLength plaintext.length with
  | .error reason => ⟨.error reason, plaintext⟩
  | .ok () =>
    match stream.apply key nonce 1 plaintext with
    | none => ⟨.error .messageTooLong, plaintext⟩
    | some ciphertext =>
      match sourceAuthenticate stream mac key nonce aad ciphertext with
      | none => ⟨.error .messageTooLong, ciphertext⟩
      | some tag => ⟨.ok tag, ciphertext⟩

def sourceOpen (stream : StreamApi) (mac : MacApi) (key : Key) (nonce : Nonce)
    (aad ciphertext : List Byte) (tag : Tag) : Outcome Unit :=
  match checkLength ciphertext.length with
  | .error reason => ⟨.error reason, ciphertext⟩
  | .ok () =>
    match sourceAuthenticate stream mac key nonce aad ciphertext with
    | none => ⟨.error .messageTooLong, ciphertext⟩
    | some actual =>
      if tagDifference actual tag = 0 then
        match stream.apply key nonce 1 ciphertext with
        | none => ⟨.error .messageTooLong, ciphertext⟩
        | some plaintext => ⟨.ok (), plaintext⟩
      else ⟨.error .authenticationFailed, ciphertext⟩

end Abc.Extracted.ChaCha20Poly1305
"""


def translate(artifact, target):
    crate = AeadCrate(artifact, target)
    limit = payload_limit(crate)
    check_authenticate(crate)
    check_public(crate)
    return MODEL.format(limit=limit)
