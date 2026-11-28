import ScryptBlockMixSource

namespace Abc.Refine.Scrypt.Source

open Abc.Spec.Scrypt.Functional
open Abc.Spec.Scrypt.Alternating (Buffers current writeAndSwap storeRows store_logical even_swaps_restore)

structure SourceRomixBuffers where
  lane : Bytes
  table : Bytes
  temporary : Bytes

private def sourceLow (lane : Bytes) (stride : Nat) : Nat :=
  decodeLittleEndian (sourceRomixLoadBytes (lane.drop (sourceRomixReadOffset stride)))

private def sourceLookup (r stride cost : Nat) (table : Bytes) (before : Buffers Bytes) : Buffers Bytes :=
  let active := current before
  let offset := sourceRomixRowOffset stride (sourceLow active stride) cost
  let xored := List.zipWith sourceRomixXorByte active ((table.drop offset).take stride)
  let mixed := sourceBlockMixBytes r xored
  if before.readScratch then ⟨mixed, xored, false⟩ else ⟨xored, mixed, true⟩

/-- The table stores the exact snapshots of the first pass in byte order.
The lookup pass XORs the active buffer before writing to the spare and swapping. -/
def sourceRomix (lane table temporary : Bytes) (cost : Nat) : SourceRomixBuffers :=
  let stride := lane.length
  let r := stride / 128
  let saved := storeRows (sourceBlockMixBytes r) ⟨lane, temporary, false⟩
    (sourceRomixFillCount table.length stride)
  let packed := saved.2.toList.flatten
  let final := iterate (sourceLookup r stride cost packed) saved.1 (sourceRomixLookupCount cost)
  ⟨final.lane, packed, final.scratch⟩

theorem sourceRomixIndex_refines (low exponent : Nat) :
    sourceRomixIndex low (2^exponent) = (low % 2^64) &&& (2^exponent - 1) := by rfl

theorem sourceRomixRead_refines (lane : Bytes) (stride : Nat) (length : lane.length = stride)
    (strideFits : 64 ≤ stride) :
    sourceLow lane stride = decodeLittleEndian (lane.drop (lane.length - 64)) % 2^64 := by
  have enough : 8 ≤ (lane.drop (lane.length - 64)).length := by simp [List.length_drop]; omega
  simp only [sourceLow, sourceRomixLoadBytes, sourceRomixReadOffset, ← length]
  exact low_eight _ enough

theorem sourceRomixRowOffset_refines (lane : Bytes) (stride exponent : Nat) (length : lane.length = stride)
    (strideFits : 64 ≤ stride) :
    sourceRomixRowOffset stride (sourceLow lane stride) (2^exponent) =
      machineIndex (decodeLittleEndian (lane.drop (lane.length - 64))) 64 exponent * stride := by
  rw [sourceRomixRowOffset, sourceRomixRead_refines lane stride length strideFits]
  rfl

theorem sourceRomixRow_in_range (lane : Bytes) (stride exponent : Nat) (length : lane.length = stride)
    (strideFits : 64 ≤ stride) (costFits : exponent ≤ 64) :
    sourceRomixRowOffset stride (sourceLow lane stride) (2^exponent) + stride ≤ 2^exponent * stride := by
  rw [sourceRomixRowOffset_refines lane stride exponent length strideFits,
    machineIndex_refines _ _ _ costFits costFits, ← Nat.succ_mul]
  exact Nat.mul_le_mul_right stride (Nat.mod_lt _ (Nat.two_pow_pos exponent))

private def Sized (stride : Nat) (buffer : Buffers Bytes) : Prop :=
  buffer.lane.length = stride ∧ buffer.scratch.length = stride

private theorem current_size (buffer : Buffers Bytes) (size : Sized stride buffer) :
    (current buffer).length = stride := by
  rcases size with ⟨lane, spare⟩
  cases mode : buffer.readScratch
  · simpa [current, mode] using lane
  · simpa [current, mode] using spare

private theorem chunks_size (chunks : List Chunk) :
    (chunks.flatMap List.ofFn).length = chunks.length * 64 := by
  induction chunks with
  | nil => rfl
  | cons head tail ih => simp [ih, Nat.succ_mul]

private theorem rfc_mix_size (r : Nat) (lane : Bytes) : (blockMix rfcSalsaBytes r lane).length = 128 * r := by
  unfold blockMix
  rw [chunks_size]
  simp
  omega

private theorem write_size (mix : Bytes → Bytes) (stride : Nat)
    (mixSize : ∀ bytes, bytes.length = stride → (mix bytes).length = stride)
    (before : Buffers Bytes) (size : Sized stride before) : Sized stride (writeAndSwap mix before) := by
  rcases size with ⟨lane, spare⟩
  cases mode : before.readScratch
  · simpa [Sized, writeAndSwap, mode] using And.intro lane (mixSize _ lane)
  · simpa [Sized, writeAndSwap, mode] using And.intro (mixSize _ spare) spare

private theorem saved_sizes (mix : Bytes → Bytes) (stride : Nat)
    (mixSize : ∀ bytes, bytes.length = stride → (mix bytes).length = stride)
    (initial : Buffers Bytes) (shape : Sized stride initial) (n : Nat) :
    let saved := storeRows mix initial n
    Sized stride saved.1 ∧ ∀ row ∈ saved.2.toList, List.length row = stride := by
  induction n with
  | zero => exact ⟨shape, by simp [storeRows]⟩
  | succ n ih =>
    let previous := storeRows mix initial n
    change Sized stride (writeAndSwap mix previous.1) ∧
      ∀ row ∈ (previous.2.push (current previous.1)).toList, List.length row = stride
    exact ⟨write_size mix stride mixSize _ ih.1, fun row mem => by
      rw [Array.toList_push, List.mem_append, List.mem_singleton] at mem
      rcases mem with mem | rfl
      · exact ih.2 row mem
      · exact current_size _ ih.1⟩

private theorem saved_refines (r : Nat) (initial : Buffers Bytes) (positive : 0 < r)
    (shape : Sized (128*r) initial) (n : Nat) :
    storeRows (sourceBlockMixBytes r) initial n = storeRows (blockMix rfcSalsaBytes r) initial n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    let previous := storeRows (blockMix rfcSalsaBytes r) initial n
    have dimensions := (saved_sizes _ _ (fun bytes _ => rfc_mix_size r bytes) initial shape n).1
    change Sized (128*r) previous.1 at dimensions
    simp only [storeRows, ih]
    change (writeAndSwap (sourceBlockMixBytes r) previous.1, previous.2.push (current previous.1)) =
      (writeAndSwap (blockMix rfcSalsaBytes r) previous.1, previous.2.push (current previous.1))
    cases mode : previous.1.readScratch
    · simp [writeAndSwap, mode, sourceBlockMixBytes_refines r _ positive dimensions.1]
    · simp [writeAndSwap, mode, sourceBlockMixBytes_refines r _ positive dimensions.2]

private theorem saved_state (mix : Bytes → Bytes) (initial : Buffers Bytes) (count : Nat) :
    (storeRows mix initial count).1 = iterate (writeAndSwap mix) initial count := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [storeRows, iterate, ih]

private theorem flatten_size (rows : List Bytes) (stride : Nat) (uniform : ∀ row ∈ rows, List.length row = stride) :
    rows.flatten.length = rows.length * stride := by
  induction rows with
  | nil => simp
  | cons head tail ih =>
    have headSize := uniform head (List.mem_cons_self ..)
    have tailSize := ih (fun row mem => uniform row (List.mem_cons_of_mem _ mem))
    simp [headSize, tailSize, Nat.add_mul, Nat.add_comm]

private theorem lookup_mode (r stride cost : Nat) (table : Bytes) (before : Buffers Bytes) :
    (sourceLookup r stride cost table before).readScratch = !before.readScratch := by
  cases mode : before.readScratch <;> simp [sourceLookup, mode]

private theorem lookup_even (r stride cost : Nat) (table : Bytes) (before : Buffers Bytes) (pairs : Nat) :
    (iterate (sourceLookup r stride cost table) before (2*pairs)).readScratch = before.readScratch := by
  induction pairs with
  | zero => rfl
  | succ pairs ih =>
    rw [Nat.mul_succ]
    simp only [iterate, lookup_mode, Bool.not_not, ih]

private theorem lookup_step (r exponent : Nat) (rows : Array Bytes) (before : Buffers Bytes)
    (default : Bytes) (positive : 0 < r) (costFits : exponent ≤ 64)
    (shape : Sized (128*r) before) (rowCount : rows.size = 2^exponent)
    (uniform : ∀ row ∈ rows.toList, List.length row = 128*r) :
    let after := sourceLookup r (128*r) (2^exponent) rows.toList.flatten before
    let ops := byteOps rfcSalsaBytes r
    let value := current before
    let index := machineIndex (ops.integerify value) 64 exponent
    Sized (128*r) after ∧ current after = ops.blockMix (ops.xor value (rows.getD index default)) := by
  let active := current before
  let index := machineIndex (decodeLittleEndian (active.drop (active.length-64))) 64 exponent
  have activeSize : active.length = 128*r := current_size _ shape
  have strideFits : 64 ≤ 128*r := by omega
  have rowIndex : index < rows.size := by
    rw [rowCount]
    unfold index
    rw [machineIndex_refines _ _ _ costFits costFits]
    exact Nat.mod_lt _ (Nat.two_pow_pos exponent)
  have rowIndexList : index < rows.toList.length := by simpa using rowIndex
  have selected : (rows.toList.flatten.drop (index * (128*r))).take (128*r) = rows.getD index default := by
    rw [packed_lookup rows.toList (128*r) index uniform rowIndexList, Array.getD_eq_getD_getElem?,
      getElem?_pos rows index rowIndex, Option.getD_some]
    simp
  have rowSize : (rows.getD index default).length = 128*r := by
    rw [← selected, packed_lookup rows.toList (128*r) index uniform rowIndexList]
    exact uniform rows.toList[index] (List.getElem_mem rowIndexList)
  let xored := List.zipWith sourceRomixXorByte active (rows.getD index default)
  have xorSize : xored.length = 128*r := by
    rw [show xored.length = _ from List.length_zipWith, activeSize, rowSize, Nat.min_self]
  have mixRefines := sourceBlockMixBytes_refines r xored positive xorSize
  have offset := sourceRomixRowOffset_refines active (128*r) exponent activeSize strideFits
  change Sized _ (sourceLookup r _ _ _ before) ∧ current (sourceLookup r _ _ _ before) =
    blockMix rfcSalsaBytes r xored
  have sourceRow : (rows.toList.flatten.drop (sourceRomixRowOffset (128*r) (sourceLow active (128*r))
      (2^exponent))).take (128*r) = rows.getD index default := by
    rw [offset]
    exact selected
  simp only [sourceLookup, ← show active = current before from rfl, sourceRow]
  change Sized _ (if before.readScratch then ⟨sourceBlockMixBytes r xored, xored, false⟩
    else ⟨xored, sourceBlockMixBytes r xored, true⟩) ∧
    current (if before.readScratch then ⟨sourceBlockMixBytes r xored, xored, false⟩
    else ⟨xored, sourceBlockMixBytes r xored, true⟩) = blockMix rfcSalsaBytes r xored
  cases before.readScratch <;> simp [Sized, current, xorSize, rfc_mix_size, mixRefines]

private theorem lookups_refine (r exponent : Nat) (rows : Array Bytes) (initial : Buffers Bytes)
    (default : Bytes) (positive : 0 < r) (costFits : exponent ≤ 64)
    (shape : Sized (128*r) initial) (rowCount : rows.size = 2^exponent)
    (uniform : ∀ row ∈ rows.toList, List.length row = 128*r) (n : Nat) :
    let after := iterate (sourceLookup r (128*r) (2^exponent) rows.toList.flatten) initial n
    let ops := byteOps rfcSalsaBytes r
    Sized (128*r) after ∧ current after = iterate (fun value =>
      ops.blockMix (ops.xor value (rows.getD (machineIndex (ops.integerify value) 64 exponent) default)))
      (current initial) n := by
  induction n with
  | zero => exact ⟨shape, rfl⟩
  | succ n ih =>
    have step := lookup_step r exponent rows
      (iterate (sourceLookup r (128*r) (2^exponent) rows.toList.flatten) initial n)
      default positive costFits ih.1 rowCount uniform
    have eq := step.2
    rw [ih.2] at eq
    exact ⟨step.1, eq⟩

private theorem sourceRomix_spec (r exponent : Nat) (lane table temporary : Bytes) (positive : 0 < r)
    (laneSize : lane.length = 128*r) (tableSize : table.length = lane.length * 2^(exponent+1))
    (temporarySize : temporary.length = lane.length) (costFits : exponent+1 ≤ 64) :
    let result := sourceRomix lane table temporary (2^(exponent+1))
    result.lane = rfcRomix (byteOps rfcSalsaBytes r) lane (2^(exponent+1)) ∧
    result.lane.length = lane.length ∧ result.table.length = table.length ∧
    result.temporary.length = temporary.length := by
  let cost := 2^(exponent+1)
  let initial : Buffers Bytes := ⟨lane, temporary, false⟩
  let mix := blockMix rfcSalsaBytes r
  let saved := storeRows mix initial cost
  let result := iterate (sourceLookup r (128*r) cost saved.2.toList.flatten) saved.1 cost
  have stridePositive : 0 < lane.length := by omega
  have rEq : lane.length / 128 = r := by omega
  have fillCount : sourceRomixFillCount table.length lane.length = cost := by
    rw [sourceRomixFillCount, tableSize, Nat.mul_comm lane.length, Nat.mul_div_cancel _ stridePositive]
  have fit : Sized (128*r) initial := ⟨laneSize, temporarySize.trans laneSize⟩
  have dimensions := saved_sizes mix (128*r) (fun bytes _ => rfc_mix_size r bytes) initial fit cost
  have logical : (current saved.1, saved.2) = fillTable mix lane cost :=
    store_logical mix initial cost
  have count : saved.2.size = cost :=
    (congrArg (fun row : Bytes × Array Bytes => row.2.size) logical).trans (fill_size mix lane cost)
  have looked := lookups_refine r (exponent+1) saved.2 saved.1 lane positive costFits
    dimensions.1 count dimensions.2 cost
  have evenCost : cost = 2 * 2^exponent := by simp [cost, Nat.pow_succ, Nat.mul_comm]
  have fillMode : saved.1.readScratch = false := by
    show (storeRows mix initial cost).1.readScratch = false
    rw [saved_state, evenCost, even_swaps_restore]
  have lookupMode : result.readScratch = false := by
    show (iterate (sourceLookup r (128*r) cost saved.2.toList.flatten) saved.1 cost).readScratch = false
    have restores := lookup_even r (128*r) cost saved.2.toList.flatten saved.1 (2^exponent)
    rw [← evenCost] at restores
    exact restores.trans fillMode
  have output : current result = workspaceRomix (byteOps rfcSalsaBytes r) lane 64 (exponent+1) := by
    unfold workspaceRomix
    change current result = (match fillTable mix lane cost with
      | (value, rows) => iterate (fun active => mix (List.zipWith (· ^^^ ·) active (rows.getD
          (machineIndex (decodeLittleEndian (active.drop (active.length-64))) 64 (exponent+1)) lane))) value cost)
    rw [← logical]
    exact looked.2
  have contents := output.trans (romix_refines _ _ _ _ costFits costFits)
  have packedLength : saved.2.toList.flatten.length = table.length := by
    rw [flatten_size _ _ dimensions.2, Array.length_toList, count, tableSize, laneSize, Nat.mul_comm]
  have sourceResult : sourceRomix lane table temporary cost = ⟨result.lane, saved.2.toList.flatten, result.scratch⟩ := by
    unfold sourceRomix
    simp only [fillCount, rEq, sourceRomixLookupCount]
    have savedEq : storeRows (sourceBlockMixBytes r) ⟨lane, temporary, false⟩ cost = saved :=
      saved_refines r initial positive fit cost
    rw [laneSize, savedEq]
  rw [current, lookupMode, if_neg Bool.false_ne_true] at contents
  change (sourceRomix lane table temporary cost).lane = _ ∧
    (sourceRomix lane table temporary cost).lane.length = _ ∧
    (sourceRomix lane table temporary cost).table.length = _ ∧
    (sourceRomix lane table temporary cost).temporary.length = _
  rw [sourceResult]
  exact ⟨contents, looked.1.1.trans laneSize.symm, packedLength,
    looked.1.2.trans (temporarySize.trans laneSize).symm⟩

theorem sourceRomix_refines (r exponent : Nat) (lane table temporary : Bytes) (positive : 0 < r)
    (laneSize : lane.length = 128*r) (tableSize : table.length = lane.length * 2^(exponent+1))
    (temporarySize : temporary.length = lane.length) (costFits : exponent+1 ≤ 64) :
    (sourceRomix lane table temporary (2^(exponent+1))).lane =
      rfcRomix (byteOps rfcSalsaBytes r) lane (2^(exponent+1)) :=
  (sourceRomix_spec r exponent lane table temporary positive laneSize tableSize temporarySize costFits).1

theorem sourceRomix_buffer_lengths (r exponent : Nat) (lane table temporary : Bytes) (positive : 0 < r)
    (laneSize : lane.length = 128*r) (tableSize : table.length = lane.length * 2^(exponent+1))
    (temporarySize : temporary.length = lane.length) (costFits : exponent+1 ≤ 64) :
    let result := sourceRomix lane table temporary (2^(exponent+1))
    result.lane.length = lane.length ∧ result.table.length = table.length ∧
    result.temporary.length = temporary.length :=
  (sourceRomix_spec r exponent lane table temporary positive laneSize tableSize temporarySize costFits).2

theorem sourceRomix_lane_length (r exponent : Nat) (lane table temporary : Bytes) (positive : 0 < r)
    (laneSize : lane.length = 128*r) (tableSize : table.length = lane.length * 2^(exponent+1))
    (temporarySize : temporary.length = lane.length) (costFits : exponent+1 ≤ 64) :
    (sourceRomix lane table temporary (2^(exponent+1))).lane.length = lane.length :=
  (sourceRomix_buffer_lengths r exponent lane table temporary positive laneSize tableSize temporarySize costFits).1

#print axioms sourceRomixIndex_refines
#print axioms sourceRomixRead_refines
#print axioms sourceRomixRowOffset_refines
#print axioms sourceRomixRow_in_range
#print axioms sourceRomix_refines
#print axioms sourceRomix_buffer_lengths
#print axioms sourceRomix_lane_length

end Abc.Refine.Scrypt.Source
