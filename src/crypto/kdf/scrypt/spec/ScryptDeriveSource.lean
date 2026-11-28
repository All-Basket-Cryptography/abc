import ScryptRomixSource

namespace Abc.Refine.Scrypt.Source

open Abc.Spec.Scrypt.Functional

inductive DeriveError where
  | outputLength
  | workspaceTooSmall
  deriving DecidableEq

/-- Success-path semantics of the two PBKDF2 calls, with the original
contiguous lane, table, and temporary views bound by the LLBC lowering. -/
private def sourceLanes (stride cost : Nat) (input table temporary : Bytes) : Nat → Bytes
  | 0 => []
  | count + 1 =>
    let current := sourceRomix (input.take stride) table temporary cost
    current.lane ++ sourceLanes stride cost (input.drop stride) current.table current.temporary count

def sourceDerive (pbkdf2 : Pbkdf2) (parameters : DeriveParameters)
    (password salt output workspace : Bytes) : Except DeriveError Bytes :=
  let p := sourceDeriveParameters parameters
  if output.isEmpty || decide (output.length > sourceDeriveMaxOutput) then .error .outputLength
  else if p.workspaceBytes > workspace.length then .error .workspaceTooSmall
  else
    let memory := workspace.take p.workspaceBytes
    let lanes := memory.take p.inputBytes
    let rest := memory.drop p.inputBytes
    let table := rest.take p.tableBytes
    let temporary := rest.drop p.tableBytes
    let initial := pbkdf2 password salt sourceDeriveInitialIterations lanes.length
    let mixed := sourceLanes p.stride p.cost initial table temporary (lanes.length / p.stride)
    .ok (pbkdf2 password mixed sourceDeriveFinalIterations output.length)

theorem sourceDeriveInitialIterations_eq : sourceDeriveInitialIterations = 1 := rfl
theorem sourceDeriveFinalIterations_eq : sourceDeriveFinalIterations = 1 := rfl
theorem sourceDeriveMaxOutput_eq : sourceDeriveMaxOutput = (2^32 - 1) * 32 := rfl
theorem sourceDeriveParameters_eq (p : DeriveParameters) : sourceDeriveParameters p = p := by
  cases p
  rfl

theorem sourceDerive_rejects_output (pbkdf2 : Pbkdf2) (p : DeriveParameters)
    (password salt output workspace : Bytes)
    (invalid : output.length = 0 ∨ (2^32 - 1) * 32 < output.length) :
    sourceDerive pbkdf2 p password salt output workspace = .error .outputLength := by
  rcases invalid with empty | tooLong
  · have nil : output = [] := List.length_eq_zero_iff.mp empty
    simp [sourceDerive, nil]
  · simp [sourceDerive, sourceDeriveMaxOutput_eq, tooLong]

theorem sourceDerive_rejects_workspace (pbkdf2 : Pbkdf2) (p : DeriveParameters)
    (password salt output workspace : Bytes) (positive : 0 < output.length)
    (fits : output.length ≤ (2^32 - 1) * 32) (short : workspace.length < p.workspaceBytes) :
    sourceDerive pbkdf2 p password salt output workspace = .error .workspaceTooSmall := by
  have nonempty : output.isEmpty = false := by
    cases output <;> simp_all
  simp [sourceDerive, sourceDeriveParameters_eq, sourceDeriveMaxOutput_eq, nonempty,
    Nat.not_lt.mpr fits, short]

private theorem lane_index_shift (stride index : Nat) (input : Bytes) :
    (input.drop stride).drop (index * stride) = input.drop ((index + 1) * stride) := by
  rw [List.drop_drop, Nat.add_mul, Nat.one_mul, Nat.add_comm stride]

private theorem sourceLanes_refines (r exponent count : Nat)
    (input table temporary : Bytes) (positive : 0 < r) (costFits : exponent + 1 ≤ 64)
    (inputSize : input.length = (128 * r) * count)
    (tableSize : table.length = (128 * r) * 2^(exponent + 1))
    (temporarySize : temporary.length = 128 * r) :
    sourceLanes (128 * r) (2^(exponent + 1)) input table temporary count =
      (List.range count).flatMap (fun i =>
        rfcRomix (byteOps rfcSalsaBytes r) ((input.drop (i * (128 * r))).take (128 * r))
          (2^(exponent + 1))) := by
  induction count generalizing input table temporary with
  | zero => rfl
  | succ count ih =>
    have inputParts : input.length = (128 * r) * count + 128 * r := by
      simpa only [Nat.mul_succ] using inputSize
    have laneSize : (input.take (128 * r)).length = 128 * r := by
      rw [List.length_take, Nat.min_eq_left]
      omega
    have suffixSize : (input.drop (128 * r)).length = (128 * r) * count := by
      simp [inputParts]
    have tableFit : table.length = (input.take (128 * r)).length * 2^(exponent + 1) := by
      simpa [laneSize] using tableSize
    have temporaryFit : temporary.length = (input.take (128 * r)).length := by
      simpa [laneSize] using temporarySize
    let next := sourceRomix (input.take (128 * r)) table temporary (2^(exponent + 1))
    have laneRefines := sourceRomix_refines r exponent (input.take (128 * r)) table temporary
      positive laneSize tableFit temporaryFit costFits
    have preserved := sourceRomix_buffer_lengths r exponent (input.take (128 * r)) table temporary
      positive laneSize tableFit temporaryFit costFits
    change next.lane = _ at laneRefines
    change next.lane.length = _ ∧ next.table.length = _ ∧ next.temporary.length = _ at preserved
    change next.lane ++ sourceLanes (128 * r) (2^(exponent + 1))
      (input.drop (128 * r)) next.table next.temporary count = _
    rw [laneRefines, ih _ _ _ suffixSize (preserved.2.1.trans tableSize) (preserved.2.2.trans temporarySize)]
    simp only [List.range_succ_eq_map, List.flatMap_cons, Nat.zero_mul, List.drop_zero,
      List.flatMap_map, lane_index_shift]

/-- For a constructor-valid layout, refines RFC 7914 §6 with the two
successful PBKDF2-HMAC-SHA256 invocations as the provider boundary. -/
theorem sourceDerive_refines (provider rfcPbkdf2 : Pbkdf2) (p : DeriveParameters)
    (password salt output workspace : Bytes) (r parallel exponent : Nat)
    (positive : 0 < r) (costFits : exponent + 1 ≤ 64)
    (stride : p.stride = 128 * r) (cost : p.cost = 2^(exponent + 1))
    (inputBytes : p.inputBytes = p.stride * parallel)
    (tableBytes : p.tableBytes = p.stride * p.cost)
    (workspaceBytes : p.workspaceBytes = p.inputBytes + p.tableBytes + p.stride)
    (workspaceFits : p.workspaceBytes ≤ workspace.length)
    (outputPositive : 0 < output.length) (outputFits : output.length ≤ (2^32 - 1) * 32)
    (providerLength : (provider password salt 1 p.inputBytes).length = p.inputBytes)
    (pbkdf2Contract : ∀ salt length, provider password salt 1 length = rfcPbkdf2 password salt 1 length) :
    sourceDerive provider p password salt output workspace =
      .ok (deriveWith rfcPbkdf2
        (fun lane => rfcRomix (byteOps rfcSalsaBytes r) lane (2^(exponent + 1)))
        password salt r parallel output.length) := by
  have nonempty : output.isEmpty = false := by
    cases output <;> simp_all
  let memory := workspace.take p.workspaceBytes
  have memorySize : memory.length = p.workspaceBytes := by simp [memory, Nat.min_eq_left workspaceFits]
  have laneSize : (memory.take p.inputBytes).length = p.inputBytes := by
    rw [List.length_take, memorySize, Nat.min_eq_left]
    omega
  have restSize : (memory.drop p.inputBytes).length = p.tableBytes + p.stride := by
    rw [List.length_drop, memorySize]
    omega
  have tableSize : ((memory.drop p.inputBytes).take p.tableBytes).length = (128 * r) * 2^(exponent + 1) := by
    rw [List.length_take, restSize, Nat.min_eq_left (Nat.le_add_right _ _), tableBytes, stride, cost]
  have temporarySize : ((memory.drop p.inputBytes).drop p.tableBytes).length = 128 * r := by
    rw [List.length_drop, restSize, Nat.add_sub_cancel_left, stride]
  have inputSize : (provider password salt 1 p.inputBytes).length = (128 * r) * parallel := by
    rw [providerLength, inputBytes, stride]
  have stridePositive : 0 < p.stride := by
    rw [stride]
    omega
  have laneCount : p.inputBytes / p.stride = parallel := by
    rw [inputBytes, Nat.mul_comm, Nat.mul_div_cancel _ stridePositive]
  unfold sourceDerive
  rw [sourceDeriveParameters_eq, sourceDeriveMaxOutput_eq, nonempty, sourceDeriveInitialIterations_eq,
    sourceDeriveFinalIterations_eq]
  simp only [Nat.not_lt.mpr outputFits, Nat.not_lt.mpr workspaceFits, decide_false, Bool.or_self, if_false]
  change Except.ok (provider password
    (sourceLanes p.stride p.cost (provider password salt 1 (memory.take p.inputBytes).length)
      ((memory.drop p.inputBytes).take p.tableBytes) ((memory.drop p.inputBytes).drop p.tableBytes)
      ((memory.take p.inputBytes).length / p.stride)) 1 output.length) = _
  rw [laneSize, laneCount, stride, cost,
    sourceLanes_refines r exponent parallel _ _ _ positive costFits inputSize tableSize temporarySize]
  unfold deriveWith
  simp only [pbkdf2Contract, inputBytes, stride]

#print axioms sourceDeriveInitialIterations_eq
#print axioms sourceDeriveFinalIterations_eq
#print axioms sourceDeriveMaxOutput_eq
#print axioms sourceDeriveParameters_eq
#print axioms sourceDerive_rejects_output
#print axioms sourceDerive_rejects_workspace
#print axioms sourceDerive_refines

end Abc.Refine.Scrypt.Source
