"""Lower the active ROMix loops on symbolic, disjoint workspace slices."""

from tools.verification.keccak.llbc import (
    Cell, Execution, Iteration, Product, Ref, Scalar, array, function_code, name, reference, require, slice_cells, uint,
)
from tools.verification.scrypt.blockmix_llbc import Buffer, Index, size


class RomixExecution(Execution):
    def __init__(self, crate):
        self.stride = size("stride")
        self.table_length = size("tableLength")
        self.active = Ref(Cell(Buffer("active", size(0), self.stride)))
        self.spare = Ref(Cell(Buffer("spare", size(0), self.stride)))
        self.table = Ref(Cell(Buffer("table", size(0), self.table_length)))
        super().__init__(crate, {1: self.active, 2: self.table, 3: self.spare, 4: size("cost")})
        self.events = []
        self.fill_width = None
        self.lookup_limit = None
        self.low_region = None
        self.low_offset = None
        self.low_reverse = None
        self.table_row = None
        self.lookup_offset = None
        self.lookup_index = None
        self.value = Cell(Scalar("U8", "value"))
        self.sample = Cell(Scalar("U8", "sample"))

    def binary(self, operator, lhs, rhs):
        require(lhs.kind == rhs.kind == "Usize", "Expected a ROMix machine-size expression")
        arithmetic = {"Add": "+", "Sub": "-", "Mul": "*", "Div": "/", "Rem": "%"}
        bitwise = {"BitAnd": "&&&", "BitOr": "|||", "BitXor": "^^^"}
        if isinstance(operator, dict):
            op, semantics = next(iter(operator.items()))
            require(len(operator) == 1 and op in arithmetic and semantics == "Panic", "Unexpected ROMix arithmetic")
            return size(f"({lhs.value} {arithmetic[op]} {rhs.value})")
        require(operator in bitwise and self.lookup_index is None, "Unexpected ROMix mask operation")
        self.lookup_index = size(f"({lhs.value} {bitwise[operator]} {rhs.value})")
        return self.lookup_index

    def rvalue(self, node):
        match node:
            case {"Aggregate": [{"Adt": [{"id": kind, "builtin": None}, None, None]}, operands]}:
                path = name(self.crate.data["type_decls"][kind])
                require(path[:-1] == ("core", "ops", "range"), "Expected a ROMix range")
                bounds = [self.operand(op) for op in operands]
                if path[-1] == "Range":
                    require(len(bounds) == 2 and bounds[0] == size(0) and bounds[1].kind == "Usize" and
                            self.lookup_limit is None, "Expected a zero-based ROMix lookup range")
                    self.lookup_limit = bounds[1]
                    return Iteration("range", iter([size("iteration")]))
                require(path[-1] in ("RangeFrom", "RangeTo") and len(bounds) == 1 and bounds[0].kind == "Usize",
                        "Expected a ROMix slice bound")
                return Index(path[-1], bounds[0])
            case {"UnaryOp": [{"Cast": {"Scalar": [{"Integer": {"Unsigned": "U64"}},
                                                    {"Integer": {"Unsigned": "Usize"}}]}}, value]}:
                low = self.operand(value)
                require(low == Scalar("U64", "low"), "Expected ROMix to cast the decoded low word")
                return size("(low % 18446744073709551616)")
            case _:
                return super().rvalue(node)

    def select(self, source, index):
        if isinstance(index, Scalar):
            return Ref(slice_cells(source)[uint(index, "Usize")])
        span = reference(source).value
        require(isinstance(span, Buffer) and isinstance(index, Index), "Expected a ROMix slice and range")
        if span == self.active.cell.value:
            require(index.kind == "RangeFrom" and self.low_region is None and index.bound.value == "(stride - 64)",
                    "Expected ROMix's last 64-byte input block")
            self.low_region = index.bound
            return Ref(Cell(array(Scalar("U8", i) for i in range(64))))
        require(span.role == "table", "Unexpected ROMix slice access")
        if index.kind == "RangeFrom":
            require(span == self.table.cell.value and self.lookup_offset is None, "Expected one ROMix table offset")
            self.lookup_offset = index.bound
            return Ref(Cell(Buffer("table", index.bound, self.binary({"Sub": "Panic"}, span.length, index.bound))))
        require(span.offset == self.lookup_offset and index.bound == self.stride and self.table_row is None,
                "Expected one stride-sized ROMix table row")
        self.table_row = Buffer("row", span.offset, index.bound)
        return Ref(Cell(self.table_row))

    def call(self, call):
        callee, widths = self.crate.callee(call)
        args = [self.operand(argument) for argument in call["args"]]
        value = Product(())
        match callee, widths, args:
            case ("core", "slice", "len"), [], [source]:
                value = reference(source).value.length
            case ("core", "slice", "chunks_exact_mut"), [], [source, width]:
                require(source == self.table and width.kind == "Usize" and self.fill_width is None,
                        "Expected ROMix to iterate over every whole mutable table row")
                self.fill_width = width
                slot = Ref(Cell(Buffer("slot", size("fillIndex * stride"), width)))
                value = Iteration("romix_rows", iter([slot]))
            case ("core", "slice", "iter", "next"), [], [iterator] if reference(iterator).value.kind == "romix_rows":
                value = self.next(iterator, "romix_rows")
            case ("core", "iter", "range", "next"), [], [iterator]:
                value = self.next(iterator, "range")
            case ("core", "slice", "copy_from_slice"), [], [target, source]:
                require(source == self.active and
                        reference(target).value == Buffer("slot", size("fillIndex * stride"), self.stride),
                        "Expected ROMix to save the active slice in the current table row")
                self.events.append("copy")
            case ("abc_scrypt", "block_mix"), [], [source, target]:
                require(source == self.active and target == self.spare, "Expected ROMix to mix into the disjoint spare slice")
                self.events.append("mix")
            case ("core", "mem", "swap"), [], [left, right]:
                require(reference(left) is self.locals[1] and reference(right) is self.locals[3],
                        "Expected ROMix to swap the active and spare references only")
                a, b = reference(left), reference(right)
                a.value, b.value = b.value, a.value
                self.events.append("swap")
            case ("core", "slice", "index", "index"), [], [Ref() as source, index]:
                value = self.select(source, index)
            case ("core", "slice", "index", "index"), [], [index, Ref() as source]:
                value = self.select(source, index)
            case ("core", "num", "from_le_bytes" | "from_be_bytes" as endian), [], [list() as block]:
                require(len(block) == 8 and self.low_offset is None and self.low_region is not None,
                        "Expected one eight-byte ROMix Integerify load")
                indices = [uint(cell.value, "U8") for cell in block]
                first = indices[0]
                require(indices == list(range(first, first + 8)), "Expected contiguous ROMix Integerify bytes")
                self.low_offset = self.low_region if first == 0 else size(f"({self.low_region.value} + {first})")
                self.low_reverse = endian == "from_be_bytes"
                value = Scalar("U64", "low")
            case ("core", "slice", "iter_mut"), [], [source] if source == self.active:
                value = Iteration("slice", iter([Ref(self.value)]))
            case ("core", "iter", "traits", "iterator", "Iterator", "zip"), [], [Iteration("slice", items), right]:
                require(reference(right).value == self.table_row and self.table_row is not None,
                        "Expected ROMix to XOR the selected table row")
                value = Iteration("zip", iter([Product((Cell(next(items)), Cell(Ref(self.sample))))]))
            case ("core", "ops", "bit", "bitxor_assign"), [], [receiver, operand]:
                require(reference(receiver) is self.value and reference(operand) is self.sample,
                        "Expected bytewise XOR into the active ROMix slice")
                self.value.value = Scalar("U8", "value ^^^ sample")
                self.events.append("xor")
            case _:
                return super().call(call)
        self.place(call["dest"]).value = value


def lean_body(crate):
    source = RomixExecution(crate)
    body = function_code(crate.declaration("fun_decls", "romix"))
    loops = [i for i, operation in enumerate(body) if "Loop" in operation]
    require(len(loops) == 2, "Expected distinct ROMix fill and lookup passes")
    first, second = loops
    source.statements(body[:first])
    source.run_loop(body[first]["Loop"])
    require(source.events == ["copy", "mix", "swap"] and source.locals[1].value == source.spare and
            source.locals[3].value == source.active, "Unexpected ROMix fill iteration or pointer exchange")
    source.locals[1].value, source.locals[3].value = source.active, source.spare
    source.events.clear()
    source.statements(body[first + 1:second])
    source.run_loop(body[second]["Loop"])
    source.function(body[second + 1:])
    require(source.events == ["xor", "mix", "swap"] and source.locals[1].value == source.spare and
            source.locals[3].value == source.active and source.locals[0].value == Product(()),
            "Unexpected ROMix lookup iteration, pointer exchange or return")
    require(all(field is not None for field in (source.fill_width, source.lookup_limit, source.low_offset,
                                                source.lookup_index, source.lookup_offset, source.table_row)),
            "Incomplete ROMix lowering")
    byte_order = "(bytes.take 8).reverse" if source.low_reverse else "bytes.take 8"
    return "\n".join([
        "", "namespace Abc.Refine.Scrypt.Source", "",
        "def sourceRomixFillCount (tableLength stride : Nat) : Nat :=",
        f"  tableLength / {source.fill_width.value}", "",
        "def sourceRomixLookupCount (cost : Nat) : Nat :=", f"  {source.lookup_limit.value}", "",
        "def sourceRomixReadOffset (stride : Nat) : Nat :=", f"  {source.low_offset.value}", "",
        "def sourceRomixLoadBytes (bytes : List (BitVec 8)) : List (BitVec 8) :=", f"  {byte_order}", "",
        "def sourceRomixIndex (low cost : Nat) : Nat :=", f"  {source.lookup_index.value}", "",
        "def sourceRomixRowOffset (stride low cost : Nat) : Nat :=", f"  {source.lookup_offset.value}", "",
        "def sourceRomixXorByte (value sample : BitVec 8) : BitVec 8 :=", f"  {source.value.value.value}", "",
        "end Abc.Refine.Scrypt.Source", "",
    ])
