"""Replay pinned PBKDF2 LLBC with symbolic lengths, bytes and HMAC state."""

from dataclasses import dataclass

from tools.verification.keccak.llbc import Cell, Crate, Product, Ref, Scalar, array, code, copy, name, require, uint


PBKDF2 = ("abc_pbkdf2_hmac_sha256",)
HMAC = ("abc_hmac_sha256",)
ERROR = (*PBKDF2, "Error")
HMAC_ERROR = (*HMAC, "HmacError")
RESULT = ("core", "result", "Result")
FLOW = ("core", "ops", "control_flow", "ControlFlow")
OPTION = ("core", "option", "Option")
PASSWORD, SALT, OUTPUT = ("password",), ("salt",), ("output",)
ITERATIONS, INDEX, PREPARED = ("iterations",), ("blockIndex",), ("prepared",)
ENUM_INDEX, TARGET = ("enumeratedIndex",), ("chunk",)
WIDTH = 32


@dataclass(frozen=True)
class Variant:
    type_: tuple
    name: str
    fields: tuple[Cell, ...]


def variant(type_, arm, *payload):
    return Variant(type_, arm, tuple(array(payload)))


def result(value=(), *, failure=False):
    return variant(RESULT, "Err" if failure else "Ok", value)


@dataclass(frozen=True)
class Iterator:
    kind: str
    origin: object


def ref(value):
    return Ref(Cell(value))


def freeze(value):
    if isinstance(value, Ref):
        return freeze(value.cell.value)
    if isinstance(value, list):
        return tuple(freeze(cell.value) for cell in value)
    return value


def bytes_(token):
    return array(("byte", token, i) for i in range(WIDTH))


def payload(value, type_, arm):
    require(isinstance(value, Variant) and value.type_ == type_ and value.name == arm and len(value.fields) == 1,
            f"Expected {type_[-1]}::{arm}")
    return value.fields[0].value


class PbkdfCrate(Crate):
    def __init__(self, artifact, target):
        self.data = artifact["translated"]
        (target_info,) = self.data["target_information"]
        require(artifact["charon_version"] == "0.1.254" and artifact["has_errors"] is False
                and self.data["crate_name"] == PBKDF2[0] and self.data["options"]["start_from"] == ["crate::derive"]
                and target_info["key"] == target and target_info["value"]["target_pointer_size"] == 8,
                "Expected pinned 64-bit LLBC for the PBKDF2 derive closure")
        self.constants = {}
        self.collect_constants(self.data)
        self.types = {}
        self.collect_types(self.data)

    def collect_types(self, item):
        if isinstance(item, dict):
            match item:
                case {"Value": [index, ({"Adt": _} | {"Scalar": _}) as ty]}:
                    self.types[index] = ty
            for child in item.values():
                self.collect_types(child)
        elif isinstance(item, list):
            for child in item:
                self.collect_types(child)

    def type_(self, node):
        match node:
            case {"Deduplicated": index}:
                return self.types[index]
            case {"Value": [_, ty]}:
                return ty
            case _:
                raise ValueError("Unexpected PBKDF2 type reference")

    def declaration(self, section, suffix):
        (entry,) = [item for item in self.data[section] if item and item["item_meta"]["is_local"]
                    and name(item) == (*PBKDF2, suffix)]
        return entry

    def global_value(self, index):
        entry = self.data["global_decls"][index]
        require(name(entry) in {(*HMAC, "MAX_KEY_BYTES"), (*HMAC, "MAX_INPUT_BYTES"), (*HMAC, "TAG_BYTES"),
                                (*PBKDF2, "MAX_OUTPUT_BYTES")}, "Unexpected PBKDF2 global")
        return self.literal(entry["value"])

    def enum(self, index, arm):
        declaration = self.data["type_decls"][index]
        return name(declaration), declaration["kind"]["Enum"][arm]["name"]

    def callee(self, call):
        label, widths = super().callee(call)
        declaration = self.data["fun_decls"][call["func"]["Regular"]["kind"]["Fun"]]
        if label[:1] == HMAC or label == ("core", "num", "to_be_bytes"):
            receiver = declaration["item_meta"]["name"][1 if label[:1] == HMAC else 2]["Impl"]["Ty"]
            receiver = self.type_(receiver["skip_binder"])
            if label[:1] == HMAC:
                require(name(self.data["type_decls"][receiver["Adt"]["id"]]) == (*HMAC, "HmacSha256"),
                        "Expected the ABC prepared HMAC provider")
            else:
                require(receiver == {"Scalar": {"Integer": {"Unsigned": "U32"}}}, "Expected a Rust u32 index")
        return label, widths


class PbkdfExecution:
    def __init__(self, crate, args, *, decisions=(), failure=None, has_item=False):
        self.crate = crate
        self.locals = dict(enumerate(array(args), 1))
        self.decisions = iter(decisions)
        self.failure = failure
        self.has_item = has_item
        self.tests = []
        self.events = []
        self.externals = 0
        self.update_sources = []
        self.accumulators = []
        self.loop = None
        self.validation = result()

    def place(self, place):
        match place["kind"]:
            case {"Local": index}:
                return self.locals.setdefault(index, Cell(None))
            case {"Global": {"id": index}}:
                return Cell(self.crate.global_value(index))
            case {"Projection": [base, "Deref"]}:
                value = self.place(base).value
                require(isinstance(value, Ref), "Expected a PBKDF2 dereference")
                return value.cell
            case {"Projection": [base, {"Field": [None, index]}]}:
                product = self.place(base).value
                require(isinstance(product, Product) and 0 <= index < len(product.fields), "Bad PBKDF2 tuple projection")
                return product.fields[index]
            case {"Projection": [base, {"Field": [index, field]}]}:
                arm = self.place(base).value
                require(isinstance(arm, Variant) and (arm.type_, arm.name, index) in {
                    (FLOW, "Continue", 0), (FLOW, "Break", 1), (OPTION, "Some", 1)
                } and 0 <= field < len(arm.fields), "Inactive PBKDF2 enum projection")
                return arm.fields[field]
            case _:
                raise ValueError(f"Unsupported PBKDF2 place {place['kind']}")

    def operand(self, operand):
        match operand:
            case {"Const": tag}:
                return self.crate.literal(tag)
            case {"Copy": place} | {"Move": place}:
                value = self.place(place).value
                require(value is not None, "Read an uninitialized PBKDF2 operand")
                return copy(value) if "Copy" in operand else value
            case _:
                raise ValueError("Unsupported PBKDF2 operand")

    def rvalue(self, node):
        match node:
            case {"Use": [operand, "Yes" | "No"]}:
                return self.operand(operand)
            case {"Ref": {"place": place, "kind": "Shared" | "Mut" | "TwoPhaseMut"}}:
                return Ref(self.place(place))
            case {"UnaryOp": [{"Cast": {"Scalar": [{"Integer": {"Unsigned": "Usize"}},
                                                    {"Integer": {"Unsigned": ("U32" | "U64") as out}}]}}, arg]}:
                value = self.operand(arg)
                require(isinstance(value, Scalar) and value.kind == "Usize", "Unexpected PBKDF2 cast input")
                return Scalar(out, value.value)
            case {"BinaryOp": [("Gt" | "Eq") as operation, a, b]}:
                return (operation, self.operand(a), self.operand(b))
            case {"BinaryOp": [{"Sub": "Panic"}, a, b]}:
                value = uint(self.operand(a), "U64") - uint(self.operand(b), "U64")
                require(value >= 0, "PBKDF2 limit subtraction underflows")
                return Scalar("U64", value)
            case {"BinaryOp": [{"Add": "Panic"}, a, b]}:
                value, offset = self.operand(a), uint(self.operand(b), "U32")
                require(isinstance(value, Scalar) and value.kind == "U32", "Unexpected PBKDF2 index arithmetic")
                return Scalar("U32", ("add", value.value, offset))
            case {"BinaryOp": ["BitXor", a, b]}:
                return ("xor", self.operand(a), self.operand(b))
            case {"Aggregate": [{"Adt": [{"builtin": "Tuple"}, None, None]}, []]}:
                return ()
            case {"Aggregate": [{"Adt": [{"id": index}, arm, None]}, args]} if arm is not None:
                return variant(*self.crate.enum(index, arm), *(self.operand(arg) for arg in args))
            case {"Aggregate": [{"Adt": [{"id": index}, None, None]}, args]}:
                kind = name(self.crate.data["type_decls"][index])
                values = [self.operand(arg) for arg in args]
                if kind == ("core", "ops", "range", "Range") and len(values) == 2:
                    return Iterator("rounds", tuple(values))
                require(kind == ("core", "ops", "range", "RangeTo") and len(values) == 1,
                        "Unexpected PBKDF2 non-enum constructor")
                return ("prefix", values[0])
            case _:
                raise ValueError(f"Unsupported PBKDF2 value {node}")

    def run_function(self, suffix):
        declaration = self.crate.declaration("fun_decls", suffix)
        signature = declaration["signature"]
        require(signature["abi"] == "Rust" and not signature["is_unsafe"] and not signature["is_variadic"],
                "Expected a safe Rust PBKDF2 function")
        body = declaration["body"]["Structured"]
        require(body["locals"]["arg_count"] == len(self.locals), "Unexpected PBKDF2 function inputs")
        return self.run(code(body["body"]))

    def convert_error(self, error):
        if isinstance(error, Variant) and error.type_ == ERROR:
            return error
        require(isinstance(error, Variant) and error.type_ == HMAC_ERROR, "Unexpected PBKDF2 residual error")
        conversion = PbkdfExecution(self.crate, [error])
        require(conversion.run_function("from") == "Return", "PBKDF2 error conversion did not return")
        converted = conversion.locals[0].value
        require(isinstance(converted, Variant) and converted.type_ == ERROR and not converted.fields,
                "Unexpected PBKDF2 error conversion")
        return converted

    def external(self, operation, args, value, error_type=HMAC_ERROR):
        self.externals += 1
        self.events.append((operation, *map(freeze, args)))
        if self.failure and self.failure[0] == self.externals:
            return result(variant(error_type, self.failure[1]), failure=True)
        return result(value)

    def call(self, call):
        callee, widths = self.crate.callee(call)
        args = [self.operand(operand) for operand in call["args"]]
        match callee, widths, args:
            case ("core", "slice", "len"), [], [value]:
                value = Scalar("Usize", ("length", freeze(value)))
            case ("abc_pbkdf2_hmac_sha256", "validate_lengths"), [], values:
                self.events.append(("validate", *values))
                value = self.validation
            case ("abc_hmac_sha256", "new"), [], [password]:
                value = self.external("new", args, ("prepared", freeze(password)))
            case ("abc_hmac_sha256", "fork"), [], [saved]:
                value = ("active", freeze(saved), ())
                self.events.append(("fork", freeze(saved)))
            case ("abc_hmac_sha256", "update"), [], [Ref() as active, Ref() as input_]:
                setup, saved, old = active.cell.value
                require(setup == "active", "PBKDF2 updated an inactive HMAC state")
                self.update_sources.append(input_.cell)
                value = self.external("update", args, ())
                if value.name == "Ok":
                    active.cell.value = ("active", saved, (*old, freeze(input_)))
            case ("abc_hmac_sha256", "finalize"), [], [("active", _, _) as state]:
                value = self.external("finish", args, bytes_(("tag", state)))
            case ("abc_pbkdf2_hmac_sha256", "derive_block"), [], values:
                value = self.external("block", values, bytes_("block"), ERROR)
            case ("core", "result", "branch"), [], [Variant(type_=kind, name=arm, fields=[item]) as input_] if kind == RESULT:
                require(arm in {"Ok", "Err"}, "Unexpected PBKDF2 Result variant")
                value = variant(FLOW, "Continue", item.value) if arm == "Ok" else variant(FLOW, "Break", input_)
            case ("core", "result", "from_residual"), [], [input_]:
                value = result(self.convert_error(payload(input_, RESULT, "Err")), failure=True)
            case ("core", "slice", "chunks_mut"), [], [value, width]:
                value = Iterator("chunks", (freeze(value), uint(width, "Usize")))
            case ("core", "iter", "traits", "iterator", "Iterator", "enumerate"), [], [Iterator("chunks", origin)]:
                value = Iterator("enumerate", origin)
            case ("core", "iter", "traits", "collect", "into_iter"), [], [Iterator() as iterator]:
                value = iterator
            case ("core", "iter", "adapters", "enumerate", "next"), [], [Ref(Cell(Iterator("enumerate", origin)))]:
                self.events.append(("nextChunk", origin))
                pair = Product(tuple(array([Scalar("Usize", ENUM_INDEX), ref(TARGET)])))
                value = variant(OPTION, "Some", pair) if self.has_item else variant(OPTION, "None")
            case ("core", "array", "index"), [width], [source, ("prefix", limit)]:
                require(isinstance(source, Ref) and len(source.cell.value) == width, "Unexpected PBKDF2 prefix width")
                value = ref(("prefix", freeze(source), limit))
            case ("core", "slice", "copy_from_slice"), [], [target, source]:
                self.events.append(("copy", freeze(target), freeze(source)))
                value = ()
            case ("core", "num", "to_be_bytes"), [], [Scalar("U32", index)]:
                value = array(("encoded32be", index, i) for i in range(4))
            case ("core", "array", "as_slice" | "as_mut_slice"), [width], [Ref(Cell(list() as data)) as value]:
                require(len(data) == width, "Unexpected PBKDF2 slice width")
            case ("core", "num", "nonzero", "get"), [], [count]:
                value = Scalar("U32", count)
            case ("core", "iter", "range", "next"), [], [Ref(Cell(Iterator("rounds", bounds)))]:
                self.events.append(("nextRound", bounds))
                value = variant(OPTION, "Some", Scalar("U32", "round")) if self.has_item else variant(OPTION, "None")
            case ("core", "slice", "iter_mut"), [], [Ref(Cell(list() as data)) as accumulator]:
                self.accumulators.append(accumulator.cell)
                value = Iterator("mutslice", data)
            case ("core", "iter", "traits", "iterator", "Iterator", "zip"), [], [Iterator("mutslice", data), list() as terms]:
                value = Iterator("zip", iter(zip(data, terms)))
            case ("core", "iter", "adapters", "zip", "next"), [], [Ref(Cell(Iterator("zip", items)))]:
                item = next(items, None)
                value = (variant(OPTION, "Some", Product(tuple(array([Ref(item[0]), item[1].value]))))
                         if item is not None else variant(OPTION, "None"))
            case _:
                raise ValueError(f"Unsupported PBKDF2 call {callee}")
        self.place(call["dest"]).value = value

    def switch(self, switch, depth):
        data = switch["data"]
        match data["scrutinee"]:
            case {"Value": operand}:
                expression = self.operand(operand)
                choice = next(self.decisions)
                self.tests.append((expression, choice))

                def hits(raw):
                    require(set(raw) == {"Bool"}, "Expected a PBKDF2 Boolean discriminant")
                    return raw["Bool"] == choice
            case {"Discriminant": place}:
                value = self.place(place).value
                require(isinstance(value, Variant), "Expected a PBKDF2 enum discriminant")

                def hits(raw):
                    match raw:
                        case {"Discriminant": [{"id": index}, arm]}:
                            type_, name_ = self.crate.enum(index, arm)
                            require(type_ == value.type_, "Wrong PBKDF2 enum selected for branch")
                            return name_ == value.name
                        case _:
                            raise ValueError("Unexpected PBKDF2 discriminant")
            case _:
                raise ValueError("Unexpected PBKDF2 branch")
        selected = [index for literal, index in data["branches"] if hits(self.crate.raw(literal))]
        require(len(selected) <= 1, "Overlapping PBKDF2 branches")
        index = selected[0] if selected else data["fallback"]
        require(index is not None and 0 <= index < len(switch["branches"]), "Missing PBKDF2 branch")
        return self.run(code(switch["branches"][index]), depth)

    def run(self, instructions, depth=0):
        for position, instruction in enumerate(instructions):
            match instruction:
                case {"Assign": [destination, expression]}:
                    self.place(destination).value = self.rvalue(expression)
                case {"Call": {"call": call}}:
                    self.call(call)
                case {"Switch": statement}:
                    control = self.switch(statement, depth)
                    if control is not None:
                        if control == "Pause":
                            self.continuations.append(instructions[position + 1:])
                        return control
                case {"Loop": region} if depth == 0:
                    require(self.loop is None, "Unexpected second dynamic PBKDF2 loop")
                    self.loop = code(region)
                    self.continuations = [instructions[position + 1:]]
                    return "Pause"
                case {"Loop": region} if depth == 1:
                    for _ in range(WIDTH + 1):
                        control = self.run(code(region), depth + 1)
                        if control == "Break":
                            break
                        require(control == "Continue", "Unexpected PBKDF2 byte loop exit")
                    else:
                        raise ValueError("PBKDF2 byte loop did not terminate")
                case {"Drop": {"place": place}}:
                    require(isinstance(self.place(place).value, Iterator), "Unexpected PBKDF2 destructor")
                case "Return":
                    return "Return"
                case {"Break": 0}:
                    return "Break"
                case {"Continue": 0}:
                    return "Continue"
                case _:
                    raise ValueError(f"Unsupported PBKDF2 statement {instruction}")

    def resume(self):
        require(self.loop is not None, "Missing the dynamic PBKDF2 loop")
        control = self.run(self.loop, depth=1)
        if control == "Break":
            for continuation in self.continuations:
                control = self.run(continuation)
                if control is not None:
                    return control
        return control


def outcome(execution, arm):
    return payload(execution.locals[0].value, RESULT, arm)


def check_error(execution, label):
    require(outcome(execution, "Err") == variant(ERROR, label), "Unexpected PBKDF2 error propagation")


def validation_limits(crate):
    args = [Scalar("U64", label) for label in ("password", "salt", "output")]
    normal = PbkdfExecution(crate, args, decisions=(False,) * 4)
    require(normal.run_function("validate_lengths") == "Return" and outcome(normal, "Ok") == (),
            "PBKDF2 length checks did not accept the all-clear path")
    tests = [test for test, _ in normal.tests]
    shape = [("Gt", args[0]), ("Gt", args[1]), ("Eq", args[2]), ("Gt", args[2])]
    require([test[:2] for test in tests] == shape and tests[2][2] == Scalar("U64", 0),
            "Unexpected PBKDF2 length tests or precedence")
    for i, label in enumerate(("PasswordTooLong", "SaltTooLong", "OutputLength", "OutputLength")):
        rejected = PbkdfExecution(crate, args, decisions=(False,) * i + (True,))
        require(rejected.run_function("validate_lengths") == "Return"
                and [test for test, _ in rejected.tests] == tests[:i + 1], "Unexpected PBKDF2 guard rejection path")
        check_error(rejected, label)
    return tuple(uint(tests[i][2], "U64") for i in (0, 1, 3))


def loop_invariant(execution, allowed):
    # A single symbolic step must retain every live-in value outside its carry cells.
    before = [(index, cell, cell.value, freeze(cell.value)) for index, cell in execution.locals.items()
              if index not in allowed]

    def check():
        for index, cell, original, value in before:
            current = execution.locals[index]
            require(current is cell and freeze(current.value) == value and
                    (not isinstance(original, Iterator) or current.value is original),
                    f"PBKDF2 step changed fixed loop input {index}")
    return check


def check_derive(crate):
    gate = ("validate", *(Scalar("U64", ("length", value)) for value in (PASSWORD, SALT, OUTPUT)))
    new = ("new", PASSWORD)
    chunk = ("nextChunk", (OUTPUT, WIDTH))
    block = ("block", ("prepared", PASSWORD), SALT, ITERATIONS, Scalar("U32", ("add", ENUM_INDEX, 1)))
    store = ("copy", TARGET, ("prefix", freeze(bytes_("block")), Scalar("Usize", ("length", TARGET))))

    def run(*, initial_error=None, failure=None, has_item=False):
        execution = PbkdfExecution(crate, [ref(PASSWORD), ref(SALT), ITERATIONS, ref(OUTPUT)],
                                    failure=failure, has_item=has_item)
        if initial_error is not None:
            execution.validation = result(variant(ERROR, initial_error), failure=True)
        control = execution.run_function("derive")
        if control == "Pause":
            invariant = loop_invariant(execution, {0})
            control = execution.resume()
            invariant()
        require(tuple(freeze(execution.locals[i].value) for i in (1, 2, 3, 4)) == (PASSWORD, SALT, ITERATIONS, OUTPUT),
                "PBKDF2 derive mutated a fixed input outside its chunk copy")
        return execution, control

    observed, control = run()
    require(control == "Return" and outcome(observed, "Ok") == () and observed.events == [gate, new, chunk],
            "Unexpected PBKDF2 output loop termination")
    observed, control = run(has_item=True)
    require(control == "Continue" and observed.events == [gate, new, chunk, block, store],
            "PBKDF2 block counter, prepared-key reuse or partial chunk copy changed")

    for label in ("PasswordTooLong", "SaltTooLong", "OutputLength"):
        observed, control = run(initial_error=label)
        require(control == "Return" and observed.events == [gate], "PBKDF2 ran work after rejecting lengths")
        check_error(observed, label)
        observed, control = run(failure=(2, label), has_item=True)
        require(control == "Return" and observed.events == [gate, new, chunk, block],
                "PBKDF2 mutated a chunk after a block rejection")
        check_error(observed, label)
    for label, mapped in (("KeyTooLong", "PasswordTooLong"), ("MessageTooLong", "SaltTooLong")):
        observed, control = run(failure=(1, label))
        require(control == "Return" and observed.events == [gate, new], "PBKDF2 ran work after HMAC setup failed")
        check_error(observed, mapped)


def check_block(crate):
    initial_state = ("active", PREPARED, ())
    salted = ("active", PREPARED, (SALT,))
    encoded = tuple(("encoded32be", INDEX, i) for i in range(4))
    first_state = ("active", PREPARED, (SALT, encoded))
    first = freeze(bytes_(("tag", first_state)))
    prefix = [("fork", PREPARED), ("update", initial_state, SALT), ("update", salted, encoded), ("finish", first_state)]
    iteration = ("nextRound", (Scalar("U32", 1), Scalar("U32", ITERATIONS)))

    def start(**kwargs):
        execution = PbkdfExecution(crate, [ref(PREPARED), ref(SALT), ITERATIONS, Scalar("U32", INDEX)], **kwargs)
        return execution, execution.run_function("derive_block")

    def initialized(**kwargs):
        execution, control = start(**kwargs)
        require(control == "Pause" and execution.events == prefix, "PBKDF2 first PRF framing or round setup changed")
        return execution

    def step_events(previous):
        state = ("active", PREPARED, (previous,))
        return [*prefix, iteration, ("fork", PREPARED), ("update", initial_state, previous), ("finish", state)], state

    done = initialized()
    require(done.resume() == "Return" and done.events == [*prefix, iteration] and freeze(outcome(done, "Ok")) == first,
            "PBKDF2 zero-additional-round return changed")

    discovery = initialized(has_item=True)
    expected, _ = step_events(first)
    require(discovery.resume() == "Continue" and discovery.events == expected
            and len(discovery.accumulators) == 1 and len(discovery.update_sources) == 3,
            "Unexpected PBKDF2 round cell wiring")
    previous_cell = discovery.update_sources[-1]
    accumulator_cell = discovery.accumulators[0]
    (previous_index,) = [i for i, cell in discovery.locals.items() if cell is previous_cell]
    (accumulator_index,) = [i for i, cell in discovery.locals.items() if cell is accumulator_cell]
    require(previous_index != accumulator_index, "PBKDF2 previous tag aliases the XOR accumulator")

    def generic(execution):
        # U1 initializes both cells. Independent bytes make the next step generic.
        prev = execution.locals[previous_index]
        acc = execution.locals[accumulator_index]
        require(freeze(prev.value) == first and freeze(acc.value) == first,
                "PBKDF2 did not initialize both round cells with U1")
        prev.value = bytes_("previous")
        acc.value = bytes_("accumulator")
        return prev, acc

    arbitrary = initialized(has_item=True)
    prev, acc = generic(arbitrary)
    old_previous, old_acc = freeze(prev.value), freeze(acc.value)
    expected, state = step_events(old_previous)
    next_ = freeze(bytes_(("tag", state)))
    invariant = loop_invariant(arbitrary, {previous_index, accumulator_index})
    require(arbitrary.resume() == "Continue" and arbitrary.events == expected and freeze(prev.value) == next_
            and freeze(acc.value) == tuple(("xor", x, y) for x, y in zip(old_acc, next_, strict=True)),
            "PBKDF2 round does not replace U and XOR all 32 accumulator bytes")
    invariant()
    finished = initialized()
    _, acc = generic(finished)
    require(finished.resume() == "Return" and finished.events == [*prefix, iteration]
            and freeze(outcome(finished, "Ok")) == freeze(acc.value), "PBKDF2 round result is not the accumulator")

    for label, mapped in (("KeyTooLong", "PasswordTooLong"), ("MessageTooLong", "SaltTooLong")):
        for slot, event_count in ((1, 2), (2, 3), (3, 4)):
            observed, control = start(failure=(slot, label))
            require(control == "Return" and observed.events == prefix[:event_count], "PBKDF2 first PRF error path changed")
            check_error(observed, mapped)
        for slot, event_count in ((4, 7), (5, 8)):
            observed = initialized(failure=(slot, label), has_item=True)
            prev, acc = generic(observed)
            old_prev, old_acc = freeze(prev.value), freeze(acc.value)
            expected, _ = step_events(old_prev)
            require(observed.resume() == "Return" and observed.events == expected[:event_count]
                    and freeze(prev.value) == old_prev and freeze(acc.value) == old_acc, "PBKDF2 round error path changed")
            check_error(observed, mapped)
