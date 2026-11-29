import SpongeProfiles

open Abc.Spec.SpongeProfiles

private def nibble (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def hexLoop : List Char → Bytes → Option Bytes
  | [], bytes => some bytes.reverse
  | high :: low :: rest, bytes => do
    let high ← nibble high
    let low ← nibble low
    hexLoop rest (BitVec.ofNat 8 (16 * high + low) :: bytes)
  | _, _ => none

private def parseHex (input : String) : Option Bytes :=
  hexLoop input.toList []

private def parseRow (line : String) : Option (String × Option Bytes × Option Bytes) := do
  match line.splitOn "|" with
  | [profile, message, name, custom, key, tuple, width, domain, outputLength, expected] =>
    let message ← parseHex message
    let name ← parseHex name
    let custom ← parseHex custom
    let key ← parseHex key
    let items ← if tuple == "-" then pure [] else (tuple.splitOn ",").mapM parseHex
    let width ← width.toNat?
    let domain ← domain.toNat?
    let outputLength ← outputLength.toNat?
    let expected ← if expected == "!" then pure none else some <$> parseHex expected
    return (profile, evaluate profile message name custom key items width domain outputLength, expected)
  | _ => none

def main (args : List String) : IO Unit := do
  let [fixture] := args | throw (IO.userError "usage: lean --run SpongeVectors.lean <vectors>")
  let lines ← IO.FS.lines fixture
  let mut knownAnswers := 0
  let mut rejected := 0
  let mut lineNumber := 0
  let mut profiles : List String := []
  for line in lines do
    lineNumber := lineNumber + 1
    if line.isEmpty || line.startsWith "#" then continue
    let some (profile, actual, expected) := parseRow line |
      throw (IO.userError s!"could not read vector row {lineNumber}")
    if actual != expected then
      throw (IO.userError s!"{profile} output mismatch on vector row {lineNumber}")
    if expected.isSome then
      knownAnswers := knownAnswers + 1
      if !profiles.contains profile then profiles := profile :: profiles
    else
      rejected := rejected + 1
  if profiles.length != 20 then
    throw (IO.userError s!"expected 20 profiles with positive vectors, found {profiles.length}")
  IO.println s!"Lean specification passed {knownAnswers} vectors and {rejected} rejection cases across {profiles.length} profiles"
