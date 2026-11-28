"""Interpret the portable AES-256 LLBC on fixed-size symbolic inputs."""

from dataclasses import dataclass

from translate import ByteOperations, path, require, statements, tag


def name(declaration):
    return tuple(item["Ident"][0] for item in declaration["item_meta"]["name"] if "Ident" in item)


@dataclass
class Cell:
    value: object = None


@dataclass(frozen=True)
class Ref:
    cell: Cell


@dataclass(frozen=True)
class Option:
    payload: Cell | None


@dataclass(frozen=True)
class Iterator:
    kind: str
    items: object


@dataclass(frozen=True)
class Function:
    index: int


@dataclass(frozen=True)
class SliceIndex:
    start: int | None
    stop: int | None


@dataclass(frozen=True)
class Scalar:
    kind: str
    value: object


def array(values):
    return [Cell(value) for value in values]


def tuple_(values):
    return tuple(array(values))


def copy(value):
    if isinstance(value, list):
        return array(copy(item.value) for item in value)
    if isinstance(value, tuple):
        return tuple_(copy(item.value) for item in value)
    return value


def byte(value):
    require(isinstance(value, Scalar) and value.kind == "U8", "Expected an AES byte")
    return value.value


def uint(value, kind):
    require(isinstance(value, Scalar) and value.kind == kind and isinstance(value.value, int), f"Expected a concrete {kind}")
    return value.value


def cells(value):
    require(isinstance(value, Ref) and isinstance(value.cell.value, list), "Expected an AES array or slice reference")
    return value.cell.value


def elements(source):
    if isinstance(source, Iterator):
        return source.items
    if isinstance(source, Ref):
        return (Ref(cell) for cell in cells(source))
    if isinstance(source, list):
        return (copy(cell.value) for cell in source)
    raise ValueError("Expected an AES iterable")


def unpack(value):
    require(isinstance(value, Scalar) and value.kind == "U32", "Expected a four-byte AES word")
    if isinstance(value.value, tuple):
        return value.value
    return tuple(Scalar("U8", (uint(value, "U32") >> shift) & 255) for shift in (24, 16, 8, 0))


def pack(values):
    values = tuple(values)
    require(len(values) == 4 and all(isinstance(item, Scalar) and item.kind == "U8" for item in values), "Bad AES word")
    return Scalar("U32", values)


class Crate(ByteOperations):
    def __init__(self, artifact, target):
        super().__init__(artifact)
        self.crate = artifact["translated"]
        (target_info,) = self.crate["target_information"]
        require(target_info["key"] == target and target_info["value"]["target_pointer_size"] == 8
                and self.crate["options"]["start_from"] == ["crate"], "Expected the complete 64-bit AES LLBC")
        self.literals = {}
        self.traits = {}
        self.globals = {}
        self.collect_values(self.crate)

    def collect_values(self, entry):
        if isinstance(entry, dict):
            match entry:
                case {"Value": [index, [literal, _]]} if isinstance(literal, dict):
                    self.literals[index] = literal
                case {"Value": [index, {"trait_decl_ref": _} as trait]}:
                    self.traits[index] = trait
            for child in entry.values():
                self.collect_values(child)
        elif isinstance(entry, list):
            for child in entry:
                self.collect_values(child)

    def literal(self, node):
        match node:
            case {"Value": [_, [payload, _]]}:
                return payload
            case {"Deduplicated": index}:
                return self.literals[index]
            case _:
                raise ValueError("Unexpected AES LLBC literal")

    def constant(self, node):
        match self.literal(node):
            case {"Integer": _}:
                kind, number = self.number({"Const": node})
                width = {"U8": 8, "U32": 32, "Usize": 64, "I32": 31}[kind]
                require(0 <= number < 2**width, "Expected a nonnegative in-range AES literal")
                return Scalar(kind, number)
            case {"Bool": value} if isinstance(value, bool):
                return Scalar("Bool", value)
            case {"FnDef": {"kind": {"Fun": index}, "generics": generics}} if not any(generics.values()):
                require(self.functions[index]["item_meta"]["is_local"], "Expected a local AES function item")
                return Function(index)
            case _:
                raise ValueError("Unsupported AES constant")

    def type_name(self, index):
        return name(self.crate["type_decls"][index])

    def function(self, suffix):
        (declaration,) = [item for item in self.functions.values()
                          if name(item) == ("abc_aes256", suffix) and item["item_meta"]["is_local"]]
        return declaration["def_id"]

    def global_cell(self, index, execution):
        if index not in self.globals:
            declaration = self.crate["global_decls"][index]
            require(declaration["item_meta"]["is_local"], "Unexpected external AES global")
            raw = declaration["value"]
            match self.literal(raw):
                case {"Call": [{"kind": {"Fun": initializer}, "generics": generics}, []]}:
                    require(not any(generics.values()), "Unexpected AES constant generic parameters")
                    result = execution.invoke(initializer, [])
                case _:
                    result = self.constant(raw)
            self.globals[index] = Cell(result)
        return self.globals[index]


class Execution:
    def __init__(self, crate, emit, hooks=None):
        self.crate = crate
        self.emit = emit
        self.hooks = hooks or {}
        self.locals = {}

    def invoke(self, index, args):
        function = self.crate.functions[index]
        signature = function["signature"]
        require(function["item_meta"]["is_local"] and signature["abi"] == "Rust"
                and not signature["is_unsafe"] and not signature["is_variadic"], "Expected a safe local AES function")
        body = function["body"]["Structured"]
        require(body["locals"]["arg_count"] == len(args) == len(signature["inputs"]), "Wrong AES function arity")
        nested = Execution(self.crate, self.emit, self.hooks)
        nested.locals = dict(enumerate(array(args), 1))
        require(nested.execute(body["body"]) == "Return", "Expected an AES function return")
        return nested.locals[0].value

    def place(self, place):
        match place["kind"]:
            case {"Local": index}:
                return self.locals.setdefault(index, Cell())
            case {"Global": {"id": index, "generics": generics}} if not any(generics.values()):
                return self.crate.global_cell(index, self)
            case {"Projection": [base, "Deref"]}:
                value = self.place(base).value
                require(isinstance(value, Ref), "Expected an AES dereference")
                return value.cell
            case {"Projection": [base, {"Field": [None, field]}]}:
                value = self.place(base).value
                require(isinstance(value, tuple) and 0 <= field < len(value), "Bad AES product projection")
                return value[field]
            case {"Projection": [base, {"Field": [1, 0]}]}:
                value = self.place(base).value
                require(isinstance(value, Option) and value.payload is not None, "Expected an AES iterator item")
                return value.payload
            case _:
                raise ValueError(f"Unsupported AES place {place['kind']}")

    def operand(self, node):
        kind, input_ = tag(node)
        if kind == "Const":
            return self.crate.constant(input_)
        require(kind in {"Move", "Copy"}, "Unsupported AES operand")
        value = self.place(input_).value
        require(value is not None, "Uninitialized AES operand")
        return copy(value) if kind == "Copy" else value

    def binary(self, operator, left, right):
        kind, mode = tag(operator)
        if kind in {"Add", "Sub", "Mul", "Rem"}:
            require(mode == "Panic", "Unexpected AES index overflow mode")
            a, b = uint(left, "Usize"), uint(right, "Usize")
            if kind == "Rem":
                require(b != 0, "AES index divides by zero")
            result = {"Add": lambda: a + b, "Sub": lambda: a - b, "Mul": lambda: a * b, "Rem": lambda: a % b}[kind]()
            require(0 <= result < 2**64, "AES index overflows usize")
            return Scalar("Usize", result)
        if kind in {"Eq", "Ne"}:
            require(mode is None, "Unexpected AES comparison mode")
            equal = uint(left, "Usize") == uint(right, "Usize")
            return Scalar("Bool", equal if kind == "Eq" else not equal)
        if kind in {"Shr", "Shl"}:
            shift = uint(right, "I32")
            require(mode == "Panic", "Unexpected AES shift overflow mode")
            if kind == "Shl" and left.kind == "U32":
                require(shift % 8 == 0 and 0 <= shift < 32, "Expected a whole-byte AES word shift")
                count = shift // 8
                return pack((unpack(left) + (Scalar("U8", 0),) * count)[count:])
            require(0 <= shift < 8, "AES byte shift overflows")
            return self.emit("<<<" if kind == "Shl" else ">>>", [byte(left), shift])
        require(mode is None and kind in {"BitAnd", "BitXor", "BitOr"}, "Unsupported AES bitwise operation")
        if kind == "BitXor" and left.kind == right.kind == "U32":
            return pack(self.binary(operator, a, b) for a, b in zip(unpack(left), unpack(right)))
        return self.emit({"BitAnd": "&&&", "BitXor": "^^^", "BitOr": "|||"}[kind], [byte(left), byte(right)])

    def rvalue(self, value):
        match value:
            case {"Use": [operand, "Yes" | "No"]}:
                return self.operand(operand)
            case {"Ref": {"place": place, "kind": "Mut" | "TwoPhaseMut" | "Shared"}}:
                return Ref(self.place(place))
            case {"BinaryOp": [operator, left, right]}:
                return self.binary(operator, self.operand(left), self.operand(right))
            case {"Aggregate": [{"Array": [_, count, None]}, operands]}:
                require(uint(self.crate.constant(count), "Usize") == len(operands), "Wrong AES array length")
                return array(self.operand(item) for item in operands)
            case {"Aggregate": [{"Adt": [{"builtin": "Tuple"}, None, None]}, operands]}:
                return tuple_(self.operand(item) for item in operands)
            case {"Aggregate": [{"Adt": [{"id": index}, None, None]}, operands]}:
                values = [self.operand(item) for item in operands]
                match self.crate.type_name(index), values:
                    case ("core", "ops", "range", "Range"), [first, last]:
                        start, stop = uint(first, first.kind), uint(last, first.kind)
                        require(stop - start <= 64 and first.kind in {"Usize", "I32"}, "Unexpected AES range width")
                        return Iterator("range", iter(Scalar(first.kind, n) for n in range(start, stop)))
                    case ("core", "ops", "range", "RangeFrom"), [start]:
                        return SliceIndex(uint(start, "Usize"), None)
                    case ("core", "ops", "range", "RangeTo"), [stop]:
                        return SliceIndex(None, uint(stop, "Usize"))
                    case ("abc_aes256", "Aes256"), [list() as key]:
                        return tuple_([key])
        raise ValueError(f"Unsupported AES rvalue {value}")

    def branch(self, switch):
        data = switch["data"]
        location, value = tag(data["scrutinee"])
        if location == "Discriminant":
            option = self.place(value).value
            require(isinstance(option, Option), "Expected an AES Option discriminant")
            test = 0 if option.payload is None else 1
        else:
            require(location == "Value", "Unexpected AES switch operand")
            test = self.operand(value)
            require(test.kind in {"Bool", "Usize"} and isinstance(test.value, int), "Secret-dependent AES branch")
        selected = data["fallback"]
        for literal, arm in data["branches"]:
            if location == "Discriminant":
                match self.crate.literal(literal):
                    case {"Discriminant": [{"id": index}, variant]}:
                        require(self.crate.type_name(index) == ("core", "option", "Option"), "Wrong AES Option type")
                        candidate = variant
                    case _:
                        raise ValueError("Wrong AES Option discriminant")
            else:
                candidate = self.crate.constant(literal)
            if candidate == test:
                selected = arm
                break
        require(selected is not None and 0 <= selected < len(switch["branches"]), "Missing AES branch")
        return self.execute(switch["branches"][selected])

    def execute(self, block):
        for instruction, value in statements(block):
            if instruction == "Assign":
                self.place(value[0]).value = self.rvalue(value[1])
            elif instruction == "Call":
                self.call(value["call"])
            elif instruction == "Switch":
                control = self.branch(value)
                if control is not None:
                    return control
            elif instruction == "Loop":
                for _ in range(65):
                    control = self.execute(value)
                    if control == "Break":
                        break
                    require(control == "Continue", "Expected a single-level AES loop control edge")
                else:
                    raise ValueError("AES finite loop did not terminate")
            elif instruction in {"Break", "Continue", "Return"}:
                require(value == (None if instruction == "Return" else 0), "Unsupported AES control edge")
                return instruction
            elif instruction in {"PlaceMention", "Drop"}:
                place = value if instruction == "PlaceMention" else value["place"]
                resolved = self.place(place).value
                if instruction == "Drop":
                    require(isinstance(resolved, (Function, Iterator)), "Unexpected AES destructor")
            else:
                raise ValueError(f"Unsupported AES instruction {instruction}")

    def call(self, call):
        pointer = call["func"]["Regular"]
        kind, callee = tag(pointer["kind"])
        args = [self.operand(operand) for operand in call["args"]]
        if kind == "Fun":
            declaration = self.crate.functions[callee]
            label = name(declaration)
            if declaration["item_meta"]["is_local"]:
                value = self.hooks[callee](self, *args) if callee in self.hooks else self.invoke(callee, args)
            else:
                consts = [uint(self.crate.constant(item), "Usize") for item in pointer["generics"]["const_generics"]]
                value = self.standard(declaration, label, consts, args)
        else:
            require(kind == "Trait", "Unsupported indirect AES call")
            ref, method = callee
            ref_kind, ref_value = tag(ref)
            trait = ref_value[1] if ref_kind == "Value" else self.crate.traits[ref_value]
            trait_id = trait["trait_decl_ref"]["skip_binder"]["id"]
            trait_decl = self.crate.crate["trait_decls"][trait_id]
            require(method == 0 and name(trait_decl) == ("core", "ops", "function", "Fn")
                    and len(args) == 2 and isinstance(args[0], Ref) and isinstance(args[1], tuple)
                    and len(args[1]) == 1, "Unexpected AES substitution callable")
            value = self.apply(args[0].cell.value, args[1][0].value)
        self.place(call["dest"]).value = value

    def apply(self, function, argument):
        require(isinstance(function, Function), "Expected a concrete AES substitution callable")
        return (self.hooks[function.index](self, argument) if function.index in self.hooks
                else self.invoke(function.index, [argument]))

    def standard(self, declaration, name_, consts, args):
        match name_, consts, args:
            case ("core", "num", "wrapping_sub"), [], [left, right]:
                self.check_numeric_impl(declaration, "U8")
                return self.emit("-", [byte(left), byte(right)])
            case ("core", "num", "rotate_left"), [], [source, distance]:
                self.check_numeric_impl(declaration, source.kind)
                advance = uint(distance, "U32")
                if source.kind == "U32":
                    require(advance % 8 == 0, "Expected a whole-byte AES word rotation")
                    count = (advance % 32) // 8
                    parts = unpack(source)
                    return pack(parts[count:] + parts[:count])
                return self.emit("rotateLeft", [byte(source), advance])
            case ("core", "convert", "num", "from"), [], [source]:
                byte(source)
                signature = declaration["signature"]
                require([self.crate.type_(ty) for ty in signature["inputs"]] == [{"Unsigned": "U8"}]
                        and self.crate.type_(signature["output"]) == {"Unsigned": "U32"},
                        "Expected u8-to-u32 widening")
                return pack([Scalar("U8", 0)] * 3 + [source])
            case ("core", "num", "from_be_bytes"), [], [list() as source]:
                self.check_numeric_impl(declaration, "U32")
                return pack(cell.value for cell in source)
            case ("core", "num", "to_be_bytes"), [], [source]:
                self.check_numeric_impl(declaration, "U32")
                return array(unpack(source))
            case ("core", "array", "repeat"), [width], [source] if 0 <= width <= 64:
                return array(copy(source) for _ in range(width))
            case ("core", "array", "map"), [width], [list() as source, mapping]:
                require(len(source) == width, "AES array map width mismatch")
                return array(self.apply(mapping, item.value) for item in source)
            case ("core", "array", "as_slice" | "as_mut_slice"), [width], [source]:
                require(len(cells(source)) == width, "AES array-as-slice width mismatch")
                return source
            case ("core", "slice", "as_chunks" | "as_chunks_mut"), [width], [source]:
                require(width > 0, "Zero-width AES slice chunk")
                data = cells(source)
                end = len(data) - len(data) % width
                return tuple_([Ref(Cell(array(data[i:i + width] for i in range(0, end, width)))), Ref(Cell(data[end:]))])
            case ("core", "array", "index" | "index_mut"), [width], [source, index]:
                require(len(cells(source)) == width, "AES fixed array width mismatch")
                return self.index(source, index)
            case ("core", "slice", "index", "index"), [], [source, index]:
                return self.index(source, index)
            case ("core", "ops", "range", "new"), [], [first, last]:
                start, stop = uint(first, "Usize"), uint(last, "Usize")
                require(stop - start < 64, "Unexpected inclusive AES range width")
                return Iterator("inclusive", iter(Scalar("Usize", n) for n in range(start, stop + 1)))
            case ("core", "array", "into_iter"), [width], [source]:
                require(len(cells(source)) == width, "AES array iterator width mismatch")
                return Iterator("slice", elements(source))
            case ("core", "slice", "iter" | "iter_mut") | ("core", "slice", "iter", "into_iter"), [], [source]:
                return Iterator("slice", elements(source))
            case ("core", "iter", "traits", "collect", "into_iter"), [], [Iterator() as source]:
                return source
            case ("core", "iter", "traits", "iterator", "Iterator", "zip"), [], [left, right]:
                return Iterator("zip", (tuple_([a, b]) for a, b in zip(elements(left), elements(right))))
            case ("core", "iter", "traits", "iterator", "Iterator", "rev"), [], [Iterator("range", items)]:
                return Iterator("rev", iter(reversed(list(items))))
            case ("core", "slice", "iter", "next"), [], [source]:
                return self.next(source, {"slice"})
            case ("core", "iter", "adapters", "zip" | "rev" as kind, "next"), [], [source]:
                return self.next(source, {kind})
            case ("core", "iter", "range", "next"), [], [source]:
                return self.next(source, {"range", "inclusive"})
        raise ValueError(f"Unsupported AES library call {name_} with const generics {consts}")

    def check_numeric_impl(self, declaration, kind):
        require(self.crate.type_(path(declaration)[2]["Impl"]["Ty"]["skip_binder"]) == {"Unsigned": kind},
                f"Expected the standard {kind} inherent implementation")

    @staticmethod
    def index(source, index):
        data = cells(source)
        if isinstance(index, SliceIndex):
            start = 0 if index.start is None else index.start
            stop = len(data) if index.stop is None else index.stop
            require(0 <= start <= stop <= len(data), "AES slice bounds violation")
            return Ref(Cell(data[start:stop]))
        index = uint(index, "Usize")
        require(0 <= index < len(data), "AES array bounds violation")
        return Ref(data[index])

    @staticmethod
    def next(source, kinds):
        require(isinstance(source, Ref) and isinstance(source.cell.value, Iterator) and source.cell.value.kind in kinds,
                "Unexpected AES iterator dispatch")
        item = next(source.cell.value.items, None)
        return Option(None if item is None else Cell(item))
