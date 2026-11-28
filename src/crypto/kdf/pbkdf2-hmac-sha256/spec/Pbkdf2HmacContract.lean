import Pbkdf2Spec

namespace Abc.Extracted.Pbkdf2

open Abc.Spec.Sha256 (Message)
open Abc.Spec.HmacSha256 (Error)

/-- The four normalized HMAC calls used by portable PBKDF2. -/
structure HmacOps (State : Type) where
  new : Message → Except Error State
  fork : State → State
  update : State → Message → Except Error State
  finish : State → Except Error Message

end Abc.Extracted.Pbkdf2

namespace Abc.Refine.Pbkdf2

open Abc.Spec.Sha256 (Message byteLengthAllowed)
open Abc.Spec.HmacSha256 (messageAllowed tag)
open Abc.Extracted.Pbkdf2 (HmacOps)

/-- The prepared context represents an original password and the message
    absorbed since initialization or copying. -/
structure HmacContract {State : Type} (ops : HmacOps State) where
  Rep : State → Message → Message → Prop
  new_refines : ∀ password, byteLengthAllowed password.length →
    ∃ state, ops.new password = .ok state ∧ Rep state password []
  fork_refines : ∀ {state password message}, Rep state password message →
    Rep (ops.fork state) password message
  update_refines : ∀ {state password message} (input : Message),
    Rep state password message → messageAllowed (message.length + input.length) →
      ∃ next, ops.update state input = .ok next ∧ Rep next password (message ++ input)
  finish_refines : ∀ {state password message}, Rep state password message →
    ops.finish state = .ok (tag password message)

end Abc.Refine.Pbkdf2
