import ScryptParametersSource
import Pbkdf2SourceRefinement
import Pbkdf2PreparedProvider

namespace Abc.Refine.Scrypt.Source

open Abc.Spec.Scrypt.Functional

/-- The callback models the bytes written by the extracted PBKDF2 operation.
Both reached calls prove successful below, so their prior contents are immaterial. -/
noncomputable def preparedPbkdf2 : Pbkdf2 :=
  fun password salt iterations length =>
    (Abc.Extracted.Pbkdf2.derive Abc.Refine.Pbkdf2.Prepared.sourceOps password salt (iterations - 1) (List.replicate length 0)).2

private def boundedRfcPbkdf2 : Pbkdf2 :=
  fun password salt iterations length =>
    (Abc.Spec.Pbkdf2.deriveModel password salt (iterations - 1) (List.replicate length 0)).2

private theorem boundedRfc_length (password salt : Bytes) (length : Nat) :
    (boundedRfcPbkdf2 password salt 1 length).length = length := by
  change (Abc.Spec.Pbkdf2.deriveModel password salt 0 (List.replicate length 0)).2.length = length
  by_cases accepted : Abc.Spec.Pbkdf2.Accepted password.length salt.length length
  · have h := (Abc.Spec.Pbkdf2.derive_model_success password salt (List.replicate length 0) 0
      (by simpa only [List.length_replicate] using accepted)).2
    simpa only [List.length_replicate] using h
  · obtain ⟨_, failure⟩ := Abc.Spec.Pbkdf2.derive_model_failure password salt (List.replicate length 0) 0
      (by simpa only [List.length_replicate] using accepted)
    rw [failure]
    exact List.length_replicate

private theorem boundedRfc_eq_material (password salt : Bytes) (length : Nat)
    (accepted : Abc.Spec.Pbkdf2.Accepted password.length salt.length length) :
    boundedRfcPbkdf2 password salt 1 length = Abc.Spec.Pbkdf2.material password salt 0 length := by
  have success := (Abc.Spec.Pbkdf2.derive_model_success password salt (List.replicate length 0) 0
    (by simpa only [List.length_replicate] using accepted)).1
  simpa only [boundedRfcPbkdf2, Nat.sub_self, List.length_replicate] using congrArg Prod.snd success

theorem preparedPbkdf2_source_refines (platform64 : System.Platform.numBits = 64)
    (password salt output : Bytes) (additionalRounds : Nat) :
    Abc.Extracted.Pbkdf2.derive Abc.Refine.Pbkdf2.Prepared.sourceOps password salt additionalRounds output =
      Abc.Spec.Pbkdf2.deriveModel password salt additionalRounds output :=
  Abc.Refine.Pbkdf2.source_derive_refines (Abc.Refine.Pbkdf2.Prepared.sourceOps_contract platform64) _ _ _ _

private theorem preparedPbkdf2_eq (platform64 : System.Platform.numBits = 64)
    (password salt : Bytes) (iterations length : Nat) :
    preparedPbkdf2 password salt iterations length = boundedRfcPbkdf2 password salt iterations length :=
  congrArg Prod.snd (preparedPbkdf2_source_refines platform64 password salt _ _)

private theorem uniform_flatMap (mix : Nat → Bytes) (indices : List Nat) (width : Nat)
    (uniform : ∀ i ∈ indices, (mix i).length = width) :
    (indices.flatMap mix).length = indices.length * width := by
  induction indices with
  | nil => simp
  | cons i rest ih =>
    have head := uniform i (by simp)
    have tail := ih (fun j member => uniform j (List.mem_cons_of_mem _ member))
    simp only [List.flatMap_cons, List.length_append, List.length_cons, head, tail, Nat.succ_mul,
      Nat.add_comm width]

private def mixLanes (r parallel cost : Nat) (lanes : Bytes) : Bytes :=
  (List.range parallel).flatMap
    (fun i => rfcRomix (byteOps rfcSalsaBytes r) ((lanes.drop (i * (128 * r))).take (128 * r)) cost)

private theorem mixLanes_length (r parallel exponent : Nat) (lanes : Bytes)
    (positive : 0 < r) (costFits : exponent + 1 ≤ 64)
    (lanesLength : lanes.length = (128 * r) * parallel) :
    (mixLanes r parallel (2^(exponent + 1)) lanes).length = (128 * r) * parallel := by
  unfold mixLanes
  rw [uniform_flatMap _ _ (128*r), List.length_range, Nat.mul_comm parallel (128*r)]
  intro i member
  let stride := 128 * r
  let lane := (lanes.drop (i * stride)).take stride
  have inside : i < parallel := List.mem_range.mp member
  have endFits : (i+1)*stride ≤ lanes.length := by
    rw [lanesLength, Nat.mul_comm (128*r)]
    exact Nat.mul_le_mul_right stride (by omega)
  have laneSize : lane.length = 128*r := by
    dsimp only [lane]
    rw [List.length_take, List.length_drop, Nat.min_eq_left]
    rw [Nat.succ_mul] at endFits
    omega
  let table : Bytes := List.replicate (lane.length * 2^(exponent+1)) 0
  let temporary : Bytes := List.replicate lane.length 0
  have tableSize : table.length = lane.length * 2^(exponent+1) := List.length_replicate
  have temporarySize : temporary.length = lane.length := List.length_replicate
  change (rfcRomix (byteOps rfcSalsaBytes r) lane (2^(exponent+1))).length = 128*r
  rw [← sourceRomix_refines r exponent lane table temporary positive laneSize tableSize temporarySize costFits,
    sourceRomix_lane_length r exponent lane table temporary positive laneSize tableSize temporarySize costFits,
    laneSize]

/-- The actual constructor and both actual PBKDF2 invocations compose with
the source ROMix result for RFC 7914 §6 on the accepted password and salt domain. -/
theorem sourceDerive_concrete_refines (platform64 : System.Platform.numBits = 64)
    (cost r parallel : Nat) (layout : DeriveParameters) (password salt output workspace : Bytes)
    (wordFits : cost < 2^64) (made : sourceParametersNew cost r parallel = .ok layout)
    (workspaceFits : layout.workspaceBytes ≤ workspace.length)
    (outputPositive : 0 < output.length) (outputFits : output.length ≤ Abc.Spec.Pbkdf2.maximumOutput)
    (passwordFits : password.length ≤ Abc.Spec.Pbkdf2.maximumPassword)
    (saltFits : salt.length ≤ Abc.Spec.Pbkdf2.maximumSalt) :
    sourceDerive preparedPbkdf2 layout password salt output workspace =
      .ok (Abc.Spec.Pbkdf2.material password
        (mixLanes r parallel cost (Abc.Spec.Pbkdf2.material password salt 0 ((128*r)*parallel))) 0 output.length) := by
  obtain ⟨⟨positive, laneCountPositive, ⟨exponent, power, exponentFits, _⟩, inputFits, _⟩, _⟩ :=
    sourceParametersNew_success cost r parallel layout wordFits made
  have outputBound : output.length ≤ (2^32 - 1)*32 := outputFits
  have initialLength : (preparedPbkdf2 password salt 1 layout.inputBytes).length = layout.inputBytes := by
    rw [preparedPbkdf2_eq platform64]
    exact boundedRfc_length _ _ _
  rw [sourceDeriveFromParameters_refines preparedPbkdf2 boundedRfcPbkdf2 _ _ _ _ _ _ _ _
    wordFits made workspaceFits outputPositive outputBound initialLength (fun _ _ => preparedPbkdf2_eq platform64 _ _ _ _)]
  have initialFits : Abc.Spec.Pbkdf2.Accepted password.length salt.length ((128*r)*parallel) :=
    ⟨passwordFits, saltFits, Nat.mul_pos (Nat.mul_pos (by decide) positive) laneCountPositive, inputFits⟩
  change Except.ok (boundedRfcPbkdf2 password
    (mixLanes r parallel cost (boundedRfcPbkdf2 password salt 1 ((128*r)*parallel))) 1 output.length) = _
  rw [boundedRfc_eq_material _ _ _ initialFits]
  have mixedLength : (mixLanes r parallel cost (Abc.Spec.Pbkdf2.material password salt 0 ((128*r)*parallel))).length =
      (128*r)*parallel := by
    rw [power]
    exact mixLanes_length _ _ _ _ positive (by omega)
      (Abc.Spec.Pbkdf2.material_length 0 _ passwordFits saltFits)
  have mixFits : (mixLanes r parallel cost (Abc.Spec.Pbkdf2.material password salt 0 ((128*r)*parallel))).length ≤
      Abc.Spec.Pbkdf2.maximumSalt := by
    rw [mixedLength]
    exact Nat.le_trans initialFits.2.2.2 (by decide)
  rw [boundedRfc_eq_material _ _ _ ⟨passwordFits, mixFits, outputPositive, outputFits⟩]

#print axioms preparedPbkdf2_source_refines
#print axioms sourceDerive_concrete_refines

end Abc.Refine.Scrypt.Source
