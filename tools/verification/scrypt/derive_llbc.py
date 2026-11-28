"""Lower scrypt derive's checked entry path and sequential workspace traversal."""

from dataclasses import dataclass

from tools.verification.keccak.llbc import code, function_code, name, require, uint


PARAMETERS = ("cost", "stride", "inputBytes", "tableBytes", "workspaceBytes")
PASSWORD, SALT, OUTPUT, WORKSPACE = ("password",), ("salt",), ("output",), ("workspace",)
FLOW = ("core", "ops", "control_flow", "ControlFlow")
OPTION = ("core", "option", "Option")
RESULT = ("core", "result", "Result")
PBKDF2_ERROR = ("abc_pbkdf2_hmac_sha256", "Error")
SCRYPT_ERROR = ("abc_scrypt", "Error")


@dataclass(frozen=True)
class Branch:
    test: tuple
    enum: tuple
    success: object = None
    failure: object = None


class Derive:
    def __init__(self, crate, choices):
        self.crate = crate
        self.choices = iter(choices)
        self.locals = dict(enumerate((None, PASSWORD, SALT, ("parameters",), OUTPUT, WORKSPACE)))
        self.tests = []
        self.events = []

    def enum(self, index, variant):
        declaration = self.crate.data["type_decls"][index]
        return name(declaration), declaration["kind"]["Enum"][variant]["name"]

    def place(self, place):
        match place["kind"]:
            case {"Local": index}:
                return self.locals[index]
            case {"Projection": [inner, "Deref"]}:
                return self.place(inner)
            case {"Projection": [inner, {"Field": [None, field]}]}:
                value = self.place(inner)
                return PARAMETERS[field] if value == ("parameters",) else value[field]
            case {"Projection": [inner, {"Field": [variant, 0]}]}:
                actual, value = self.place(inner)
                require(actual == variant, "derive read an inactive branch payload")
                return value
            case {"Global": {"id": index}}:
                declaration = self.crate.data["global_decls"][index]
                if name(declaration) == ("abc_pbkdf2_hmac_sha256", "MAX_OUTPUT_BYTES"):
                    return uint(self.crate.literal(declaration["value"]), "U64")
                require(name(declaration) == ("abc_scrypt", "ONE"), "Unknown derive global")
                value = self.crate.raw(declaration["value"])
                # NonZero<u32> contains the standard library's valid-range scalar wrapper.
                for _ in range(2):
                    match value:
                        case {"Adt": [None, [inner]]}:
                            value = self.crate.raw(inner)
                        case _:
                            raise ValueError("Unknown NonZeroU32 representation in derive")
                match value:
                    case {"Integer": {"Unsigned": ["U32", value]}}:
                        require(0 < int(value) < 2**32, "Invalid NonZeroU32 in derive")
                        return int(value)
            case _:
                raise ValueError("Unknown derive place")
        raise ValueError("Unknown derive constant value")

    def operand(self, item):
        match item:
            case {"Move": place} | {"Copy": place}:
                return self.place(place)
            case _:
                raise ValueError("Unknown derive operand")

    def write(self, dest, value):
        require(set(dest["kind"]) == {"Local"}, "derive unexpectedly writes through an LLBC place")
        self.locals[dest["kind"]["Local"]] = value

    def value(self, value):
        match value:
            case {"Use": [operand, "Yes" | "No"]}:
                return self.operand(operand)
            case {"Ref": {"place": place, "kind": "Shared" | "Mut" | "TwoPhaseMut"}}:
                return self.place(place)
            case {"UnaryOp": [{"Cast": {"Scalar": [{"Integer": {"Unsigned": "Usize"}},
                                                   {"Integer": {"Unsigned": "U64"}}]}}, operand]}:
                return self.operand(operand)
            case {"BinaryOp": ["Gt", lhs, rhs]}:
                return Branch(("greater", self.operand(lhs), self.operand(rhs)), ())
            case {"Aggregate": [{"Adt": [{"builtin": "Tuple"}, None, None]}, []]}:
                return ()
            case {"Aggregate": [{"Adt": [{"id": enum}, variant, None]}, fields]} if variant is not None:
                return self.enum(enum, variant), tuple(map(self.operand, fields))
            case {"Aggregate": [{"Adt": [{"id": kind}, None, None]}, [bound]]}:
                require(name(self.crate.data["type_decls"][kind]) == ("core", "ops", "range", "RangeTo"),
                        "Expected a derive workspace prefix")
                return ("prefix", self.operand(bound))
            case _:
                raise ValueError(f"Unknown derive value {value}")

    def local_helper(self, callee, argument):
        # The fields and error constructor are taken from their actual local bodies.
        helper = Derive(self.crate, ())
        helper.locals = {1: argument}
        require(helper.run(function_code(self.crate.declaration("fun_decls", callee))) == "Return",
                "Expected derive helper to return")
        return helper.locals[0]

    def call(self, call):
        callee, widths = self.crate.callee(call)
        require(not widths, "Unexpected const-generic derive call")
        args = [self.operand(arg) for arg in call["args"]]
        match callee, args:
            case ("core", "slice", "is_empty"), [buffer]:
                result = Branch(("empty", buffer), ())
            case ("core", "slice", "len"), [buffer]:
                result = ("length", buffer)
            case ("abc_scrypt", "workspace_size"), [parameters]:
                result = self.local_helper("workspace_size", parameters)
            case ("core", "slice", "get_mut"), [buffer, ("prefix", limit)]:
                result = Branch(("workspaceFits", buffer, limit), OPTION, ("take", buffer, limit))
            case ("core", "option", "ok_or"), [Branch(test, enum, success, None), error] if enum == OPTION:
                result = Branch(test, RESULT, success, error)
            case ("core", "slice", "split_at_mut"), [buffer, middle]:
                self.events.append(("split", buffer, middle))
                result = (("take", buffer, middle), ("drop", buffer, middle))
            case ("abc_pbkdf2_hmac_sha256", "derive"), [password, salt, iterations, output]:
                call_data = (password, salt, iterations, output)
                self.events.append(("pbkdf2", *call_data))
                result = Branch(("pbkdf2Ok", output), RESULT, (), ("pbkdf2Error", output))
            case ("core", "result", "branch"), [Branch(test, enum, success, failure)] if enum == RESULT:
                result = Branch(test, FLOW, success, failure)
            case ("core", "result", "from_residual"), [failure]:
                error = self.local_helper("from", failure) if failure[0] == "pbkdf2Error" else failure
                result = ((RESULT, "Err"), (error,))
            case ("core", "convert", "into"), [error] if error[0][0] == PBKDF2_ERROR:
                result = self.local_helper("from", error)
            case ("core", "slice", "chunks_exact_mut"), [buffer, stride]:
                result = ("chunks", buffer, stride)
            case ("core", "iter", "traits", "collect", "into_iter"), [("chunks", _, _) as chunks]:
                result = chunks
            case ("core", "slice", "iter", "next"), [("chunks", buffer, stride)]:
                test = ("nonemptyChunks", buffer, stride)
                result = Branch(test, OPTION, ("lane", buffer, stride))
            case ("abc_scrypt", "romix"), [lane, table, temporary, cost]:
                self.events.append(("romix", lane, table, temporary, cost))
                result = ()
            case _:
                raise ValueError(f"Unsupported scrypt derive call {callee} with {args}")
        self.write(call["dest"], result)

    def switch(self, switch):
        data = switch["data"]
        match data["scrutinee"]:
            case {"Value": operand}:
                branch = self.operand(operand)
                select = lambda value: value["Bool"]
            case {"Discriminant": place}:
                branch = self.place(place)

                def select(value):
                    match value:
                        case {"Discriminant": [{"id": enum}, arm]}:
                            declaration = name(self.crate.data["type_decls"][enum])
                            require(declaration == branch.enum, "derive switched the wrong enum")
                            return arm
                        case _:
                            raise ValueError("Unknown derive discriminant")
            case _:
                raise ValueError("Unknown derive switch")
        choice = next(self.choices)
        self.tests.append((branch.test, choice))
        arms = {select(self.crate.raw(raw)): index for raw, index in data["branches"]}
        require(len(arms) == len(data["branches"]) and len(switch["branches"]) == 2 and
                {arms.get(value, data["fallback"]) for value in (0, 1)} == {0, 1},
                "Expected two distinct derive branches")
        if branch.enum:
            # Option succeeds at Some (1), ControlFlow succeeds at Continue (0).
            variant = int(choice == (branch.enum == OPTION))
            self.write(place, (variant, branch.success if choice else branch.failure))
        else:
            variant = choice
        return self.run(code(switch["branches"][arms.get(variant, data["fallback"])]))

    def run(self, statements):
        for statement in statements:
            match statement:
                case {"Assign": [dest, value]}:
                    self.write(dest, self.value(value))
                case {"Call": {"call": call, "on_unwind": unwind}}:
                    require(unwind is None or code(unwind) == ["UnwindResume"],
                            "derive changes state during unwind")
                    self.call(call)
                case {"Switch": switch}:
                    outcome = self.switch(switch)
                    if outcome is not None:
                        return outcome
                case {"Loop": loop}:
                    operations = code(loop)
                    # Visit one symbolic contiguous lane and then check the exhausted branch.
                    require(self.run(operations) == "Continue" and self.run(operations) == "Break",
                            "derive does not traverse every complete lane")
                case "Return":
                    return "Return"
                case {"Break": 0}:
                    return "Break"
                case {"Continue": 0}:
                    return "Continue"
                case _:
                    raise ValueError(f"Unsupported derive LLBC statement {statement}")
        return None


def lean_body(crate):
    body = function_code(crate.declaration("fun_decls", "derive"))

    def path(*choices):
        machine = Derive(crate, choices)
        require(machine.run(body) == "Return" and next(machine.choices, None) is None,
                "Unexpected derive control-flow path")
        return machine

    success = path(False, False, True, True, True, False, True)
    [(empty, _), (greater, _), (fits, _), (initial_ok, _), (some, _), (end, _), (final_ok, _)] = success.tests
    require(empty == ("empty", OUTPUT) and greater[:2] == ("greater", ("length", OUTPUT)),
            "derive must guard the caller output before taking workspace")
    require(fits[:2] == ("workspaceFits", WORKSPACE) and some == end and some[0] == "nonemptyChunks",
            "derive must visit all complete lanes in the selected workspace")
    [(first_split, memory, input_bytes), (second_split, rest, table_bytes),
     (first_kdf, password, salt, first_iterations, lanes),
     (mix, lane, table, temporary, cost),
     (final_kdf, last_password, mixed_salt, final_iterations, output)] = success.events
    memory_view = ("take", WORKSPACE, fits[2])
    rest_view = ("drop", memory_view, input_bytes)
    lanes_view = ("take", memory_view, input_bytes)
    require(first_split == second_split == "split" and memory == memory_view and rest == rest_view and
            first_kdf == final_kdf == "pbkdf2" and password == last_password == PASSWORD and salt == SALT and
            lanes == mixed_salt == lanes_view and output == OUTPUT and initial_ok == ("pbkdf2Ok", lanes) and
            final_ok == ("pbkdf2Ok", output) and mix == "romix" and lane == ("lane", lanes, some[2]) and
            some[1] == lanes and table == ("take", rest, table_bytes) and temporary == ("drop", rest, table_bytes),
            "derive changed the dependencies between PBKDF2, ROMix and caller buffers")
    require(success.locals[0] == ((RESULT, "Ok"), ((),)), "derive did not return success with unit")

    def error(payload):
        return ((RESULT, "Err"), (payload,))

    def wrapped(payload):
        return ((SCRYPT_ERROR, "Pbkdf2"), (payload,))

    output_error = error(wrapped(((PBKDF2_ERROR, "OutputLength"), ())))
    workspace_error = error(((SCRYPT_ERROR, "WorkspaceTooSmall"), ()))
    early_paths = (
        ((True,), output_error, 0),
        ((False, True), output_error, 0),
        ((False, False, False), workspace_error, 0),
        ((False, False, True, False), error(wrapped(("pbkdf2Error", lanes))), 3),
        ((False, False, True, True, True, False, False), error(wrapped(("pbkdf2Error", output))), 5),
    )
    for choices, expected, event_count in early_paths:
        run = path(*choices)
        require(run.locals[0] == expected and run.events == success.events[:event_count] and
                run.tests == [(entry[0], choice) for entry, choice in zip(success.tests, choices)],
                "derive error return differs from the checked fallible path")

    fields = (fits[2], input_bytes, table_bytes, some[2], cost)
    require(all(field in PARAMETERS for field in fields), "derive lengths must be Parameters fields")
    return "\n".join([
        "", "namespace Abc.Refine.Scrypt.Source", "",
        "structure DeriveParameters where",
        *(f"  {field} : Nat" for field in PARAMETERS),
        "",
        "def sourceDeriveParameters (p : DeriveParameters) : DeriveParameters :=",
        f"  ⟨p.{cost}, p.{some[2]}, p.{input_bytes}, p.{table_bytes}, p.{fits[2]}⟩",
        "",
        "def sourceDeriveMaxOutput : Nat :=", f"  {greater[2]}",
        "def sourceDeriveInitialIterations : Nat :=", f"  {first_iterations}",
        "def sourceDeriveFinalIterations : Nat :=", f"  {final_iterations}",
        "", "end Abc.Refine.Scrypt.Source", "",
    ])
