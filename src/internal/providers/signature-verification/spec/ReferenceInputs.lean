import Sha256Spec
import Sha512Spec

namespace Abc.SignatureVerification.ReferenceInputs
open Abc.Spec

private def sha384Initial : Sha512.State :=
  ⟨0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4⟩

private def inputBits (bytes : List UInt8) : List (BitVec 8) :=
  bytes.map (fun byte => BitVec.ofNat 8 byte.toNat)

def sha256 (message : List UInt8) : List UInt8 :=
  ((Sha256.digest (inputBits message)).getD []).map (fun byte => UInt8.ofNat byte.toNat)

-- SHA-384 uses the FIPS 180-4 §5.3.4 initial state and the repository's SHA-512 compression.
def sha384 (message : List UInt8) : List UInt8 :=
  let padded := inputBits message ++ Sha512.padding message.length
  let state := (List.range (padded.length / 128)).foldl
    (fun state i => Sha512.compress state ((padded.drop (i * 128)).take 128)) sha384Initial
  ((Sha512.encode state).take 48).map (fun byte => UInt8.ofNat byte.toNat)

def sha512 (message : List UInt8) : List UInt8 :=
  ((Sha512.digest (inputBits message)).getD []).map (fun byte => UInt8.ofNat byte.toNat)

structure Vector where
  id : Nat
  key : List UInt8
  message : List UInt8
  signature : List UInt8
  accepts : Bool

private def nibble (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def decodeHex : List Char → List UInt8 → Option (List UInt8)
  | [], found => some found.reverse
  | a :: b :: rest, found => do
    let high ← nibble a
    let low ← nibble b
    decodeHex rest (UInt8.ofNat (16 * high + low) :: found)
  | _, _ => none

private def knownResult (encoded : String) : Option Bool :=
  match encoded with
  | "0" => some false
  | "1" => some true
  | _ => none

def replay (path : System.FilePath) (name : String) (ids : List Nat)
    (verify : Vector → Bool) : IO Unit := do
  let lines ← IO.FS.lines path
  let mut row := 0
  let mut accepted := 0
  let mut rejected := 0
  let mut validByProfile : List Nat := []
  let mut invalidByProfile : List Nat := []
  for line in lines do
    row := row + 1
    if line.isEmpty || line.startsWith "#" then continue
    let [id, key, message, signature, expected] := line.splitOn "|" |
      throw (IO.userError s!"Invalid signature fixture at line {row}")
    let some id := id.toNat? |
      throw (IO.userError s!"Invalid signature profile ID at line {row}")
    unless 1 ≤ id && id ≤ 20 do
      throw (IO.userError s!"Unknown signature profile ID at line {row}")
    unless ids.contains id do continue
    let some vector := do
      let key ← decodeHex key.toList []
      let message ← decodeHex message.toList []
      let signature ← decodeHex signature.toList []
      let expected ← knownResult expected
      pure ({id, key, message, signature, accepts := expected} : Vector) |
      throw (IO.userError s!"Invalid signature vector fields at line {row}")
    if verify vector != vector.accepts then
      throw (IO.userError s!"Lean {name} profile {id} disagrees with vector at line {row}")
    if vector.accepts then
      accepted := accepted + 1
      if !validByProfile.contains id then validByProfile := id :: validByProfile
    else
      rejected := rejected + 1
      if !invalidByProfile.contains id then invalidByProfile := id :: invalidByProfile
  for id in ids do
    unless validByProfile.contains id && invalidByProfile.contains id do
      throw (IO.userError s!"Missing valid or invalid vectors for Lean {name} profile {id}")
  IO.println s!"Lean {name} passed {accepted + rejected} vectors ({accepted} accepted, {rejected} rejected) across {ids.length} profiles"

end Abc.SignatureVerification.ReferenceInputs
