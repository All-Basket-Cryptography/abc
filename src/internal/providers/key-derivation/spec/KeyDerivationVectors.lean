import KeyDerivationReference

open Abc.Spec.KeyDerivation
open Abc.Spec.SpongeProfiles (Bytes)

private def nibble (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def parseHexLoop : List Char → Bytes → Option Bytes
  | [], output => some output.reverse
  | high :: low :: rest, output => do
    let high ← nibble high
    let low ← nibble low
    parseHexLoop rest (BitVec.ofNat 8 (16 * high + low) :: output)
  | _, _ => none

private def parseHex (encoded : String) : Option Bytes :=
  parseHexLoop encoded.toList []

private def parseDigest : String → Option Digest
  | "sha256" => some .sha256
  | "sha384" => some .sha384
  | "sha512" => some .sha512
  | "sha3-256" => some .sha3_256
  | _ => none

private def parseProfile (name : String) : Option Profile :=
  match name with
  | "tls13-expand-label-sha256" => some (.tls .sha256)
  | "tls13-expand-label-sha384" => some (.tls .sha384)
  | "kbkdf-kmac128" => some (.kmac .s128)
  | "kbkdf-kmac256" => some (.kmac .s256)
  | other =>
    let cases := [
      ("kbkdf-ctr-hmac-", Profile.counter),
      ("onestep-hmac-", Profile.onestepHmac),
      ("onestep-", Profile.onestep),
      ("x963kdf-", Profile.x963)
    ]
    cases.findSome? fun (marker, constructor) =>
      if other.startsWith marker then constructor <$> parseDigest (other.drop marker.length).toString else none

private def parseRow (line : String) : Option (String × Option Bytes × Option Bytes) := do
  match line.splitOn "|" with
  | [name, secret, info, salt, label, length, expected] =>
    let profile ← parseProfile name
    let secret ← parseHex secret
    let info ← parseHex info
    let salt ← parseHex salt
    let label ← parseHex label
    let length ← length.toNat?
    let expected ← if expected == "!" then pure none else some <$> parseHex expected
    return (name, derive Reference.primitives profile secret info salt label length, expected)
  | _ => none

def main (args : List String) : IO Unit := do
  let [fixture] := args | throw (IO.userError "usage: lean --run KeyDerivationVectors.lean <vectors>")
  let lines ← IO.FS.lines fixture
  let mut cases := 0
  let mut rejected := 0
  let mut row := 0
  let mut profiles : List String := []
  for line in lines do
    row := row + 1
    if line.isEmpty || line.startsWith "#" then continue
    let some (name, actual, expected) := parseRow line |
      throw (IO.userError s!"could not read KDF vector row {row}")
    if actual != expected then
      throw (IO.userError s!"{name} output mismatch on KDF vector row {row}")
    if expected.isSome then
      cases := cases + 1
      if !profiles.contains name then profiles := name :: profiles
    else
      rejected := rejected + 1
  if profiles.length != 20 then
    throw (IO.userError s!"expected 20 profiles with successful vectors, found {profiles.length}")
  IO.println s!"Lean specification passed {cases} vectors and {rejected} rejection cases across {profiles.length} profiles"
