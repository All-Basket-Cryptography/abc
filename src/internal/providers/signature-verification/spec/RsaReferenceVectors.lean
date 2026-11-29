import RsaEncoding
import ReferenceInputs

open SignatureVerification.RSA
open Abc.SignatureVerification.ReferenceInputs

private def digest : Sha2 → List UInt8 → List UInt8
  | .sha256 => sha256
  | .sha384 => sha384
  | .sha512 => sha512

private structure Profile where
  width : Nat
  hash : Sha2
  pss : Bool

private def profile : Nat → Option Profile
  | 1 => some ⟨256, .sha256, false⟩
  | 2 => some ⟨256, .sha384, false⟩
  | 3 => some ⟨256, .sha512, false⟩
  | 4 => some ⟨256, .sha256, true⟩
  | 5 => some ⟨256, .sha384, true⟩
  | 6 => some ⟨256, .sha512, true⟩
  | 7 => some ⟨384, .sha256, false⟩
  | 8 => some ⟨384, .sha384, false⟩
  | 9 => some ⟨384, .sha512, false⟩
  | 10 => some ⟨384, .sha256, true⟩
  | 11 => some ⟨384, .sha384, true⟩
  | 12 => some ⟨384, .sha512, true⟩
  | 13 => some ⟨512, .sha256, false⟩
  | 14 => some ⟨512, .sha512, true⟩
  | _ => none

private def verifyVector (vector : Vector) : Bool :=
  match profile vector.id with
  | some p => verify (digest p.hash) p.hash p.pss p.width vector.key vector.message vector.signature
  | none => false

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: lean --run RsaReferenceVectors.lean <vectors>")
  replay path "RSA" (List.range' 1 14) verifyVector
