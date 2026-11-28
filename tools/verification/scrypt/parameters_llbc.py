"""Lower the Rust scrypt constructor's ordered guards and checked layout arithmetic."""

from tools.verification.keccak.llbc import function_code, name, require
from tools.verification.scrypt.derive_llbc import Branch, Derive, OPTION, RESULT, SCRYPT_ERROR


PARAMETERS = ("abc_scrypt", "Parameters")
USIZE = {"Integer": {"Unsigned": "Usize"}}
U32 = {"Integer": {"Unsigned": "U32"}}
U64 = {"Integer": {"Unsigned": "U64"}}
ISIZE = {"Integer": {"Signed": "Isize"}}
COMPARISONS = {"Le": "≤", "Lt": "<", "Ge": "≥", "Gt": ">", "Eq": "=", "Ne": "≠"}


class PendingGuard(Exception):
    pass


def collect_tags(item, types, traits):
    if isinstance(item, dict):
        match item:
            case {"Value": [index, {"kind": _, "trait_decl_ref": _} as value]}:
                traits[index] = value
            case {"Value": [index, {"Scalar": _} | {"Adt": _} as value]}:
                types[index] = value
        for value in item.values():
            collect_tags(value, types, traits)
    elif isinstance(item, list):
        for value in item:
            collect_tags(value, types, traits)


def resolve(reference, definitions):
    match reference:
        case {"Value": [_, payload]}:
            return payload
        case {"Deduplicated": index}:
            return definitions[index]
    raise ValueError("Unrecognized scrypt constructor LLBC tag")


class Constructor(Derive):
    def __init__(self, crate, decisions, traits):
        super().__init__(crate, decisions)
        self.depth = len(decisions)
        self.traits = traits
        self.locals = {1: "cost", 2: "r", 3: "parallel"}

    def number(self, item, kind):
        tag = "Signed" if kind == "Isize" else "Unsigned"
        payload = self.crate.raw(item).get("Integer", {}).get(tag)
        require(payload and payload[0] == kind, f"Expected a scrypt constructor {kind} scalar")
        number = int(payload[1])
        upper = 2 ** {"Isize": 63, "Usize": 64, "U32": 32, "U64": 64}[kind]
        require(0 <= number < upper, "Invalid scrypt constructor machine scalar")
        return str(number)

    def place(self, place):
        match place["kind"]:
            case {"Global": {"id": index}}:
                declaration = self.crate.data["global_decls"][index]
                kinds = {("abc_scrypt", "BLOCK_FACTOR"): "Usize",
                         ("abc_pbkdf2_hmac_sha256", "MAX_OUTPUT_BYTES"): "U64",
                         ("core", "num", "MAX"): "Isize"}
                require(name(declaration) in kinds, "Unexpected scrypt constructor constant")
                return self.number(declaration["value"], kinds[name(declaration)])
            case _:
                return super().place(place)

    def operand(self, item):
        match item:
            case {"Const": value}:
                return self.number(value, "Usize")
            case _:
                return super().operand(item)

    def value(self, value):
        match value:
            case {"BinaryOp": [str(operator), lhs, rhs]} if operator in COMPARISONS:
                return Branch(f"{self.operand(lhs)} {COMPARISONS[operator]} {self.operand(rhs)}", ())
            case {"UnaryOp": [{"Cast": {"Scalar": [source, destination]}}, operand]}:
                require((source, destination) in ((U32, USIZE), (USIZE, U64), (ISIZE, USIZE)),
                        "Scrypt constructor added a non-value-preserving cast")
                return self.operand(operand)
            case {"Aggregate": [{"Adt": [{"id": index}, None, None]}, fields]}:
                declaration = self.crate.data["type_decls"][index]
                if name(declaration) == PARAMETERS:
                    names = [field["name"] for field in declaration["kind"]["Struct"]]
                    require(names == ["cost", "stride", "input_bytes", "table_bytes", "workspace_bytes"],
                            "Scrypt constructor changed the Parameters field order")
                else:
                    require(declaration["item_meta"]["name"][-1] == {"Builtin": ["Closure", 0]} and
                            name(declaration) == ("abc_scrypt", "new") and len(fields) == 1,
                            "Unexpected scrypt constructor aggregate")
                return tuple(map(self.operand, fields))
            case _:
                return super().value(value)

    def trait_impl(self, call, position):
        argument = call["func"]["Regular"]["generics"]["trait_refs"][position]
        trait = resolve(argument, self.traits)
        index = trait["kind"]["TraitImpl"]["id"]
        return self.crate.data["trait_impls"][index]

    def apply_closure(self, call, capture, optional):
        implementation = self.trait_impl(call, 0)
        require(implementation["src"] == {"Closure": {"kind": "FnOnce"}} and
                name(implementation) == ("abc_scrypt", "new"), "Expected the scrypt constructor closure")
        [method] = implementation["methods"]
        declaration = self.crate.data["fun_decls"][method["skip_binder"]["id"]]
        require(name(declaration) == ("abc_scrypt", "new", "call_once"), "Wrong constructor closure entry point")
        closure = Constructor(self.crate, (), self.traits)
        closure.locals = {1: capture, 2: (optional.success,)}
        require(closure.run(function_code(declaration)) == "Return", "Unresolved scrypt constructor closure")
        result = closure.locals[0]
        require(isinstance(result, Branch) and result.enum == OPTION, "Expected checked closure arithmetic")
        return Branch(f"({optional.test}) ∧ ({result.test})", OPTION, result.success)

    def call(self, call):
        callee, widths = self.crate.callee(call)
        require(not widths, "Unexpected const-generic scrypt constructor call")
        args = list(map(self.operand, call["args"]))
        match callee, args:
            case ("core", "num", "is_power_of_two"), [arg]:
                result = Branch(f"({arg} ≠ 0 ∧ ({arg} &&& ({arg} - 1)) = 0)", ())
            case ("core", "num", "trailing_zeros"), [arg]:
                result = f"(BitVec.ofNat 64 {arg}).ctz.toNat"
            case ("core", "num", "saturating_mul"), [lhs, rhs]:
                result = f"min ({lhs} * {rhs}) (2^64 - 1)"
            case ("core", "num", "checked_mul" | "checked_add" as operator), [lhs, rhs]:
                symbol = "*" if operator == "checked_mul" else "+"
                expression = f"({lhs} {symbol} {rhs})"
                result = Branch(f"{expression} < 2^64", OPTION, expression)
            case ("core", "option", "and_then"), [Branch(_, enum) as optional, capture] if enum == OPTION:
                result = self.apply_closure(call, capture, optional)
            case ("core", "result", "from_residual"), [failure]:
                implementation = self.trait_impl(call, 0)
                require(name(implementation) == ("core", "convert") and
                        failure[0] in ((SCRYPT_ERROR, "MemorySize"), (SCRYPT_ERROR, "InvalidParameters")),
                        "Unexpected scrypt constructor residual conversion")
                result = ((RESULT, "Err"), (failure,))
            case _:
                return super().call(call)
        self.write(call["dest"], result)

    def switch(self, switch):
        if len(self.tests) == self.depth:
            match switch["data"]["scrutinee"]:
                case {"Value": operand}:
                    branch = self.operand(operand)
                case {"Discriminant": place}:
                    branch = self.place(place)
                case _:
                    raise ValueError("Unsupported scrypt constructor guard")
            require(isinstance(branch, Branch) and isinstance(branch.test, str), "Expected a constructor guard")
            raise PendingGuard(branch.test)
        return super().switch(switch)


def lean_body(crate):
    types, traits = {}, {}
    collect_tags(crate.data, types, traits)
    decls = [declaration for declaration in crate.data["fun_decls"] if declaration and
             name(declaration) == ("abc_scrypt", "new") and declaration["item_meta"]["attr_info"]["public"]]
    [constructor] = decls
    require([resolve(tag, types) for tag in constructor["signature"]["inputs"]] == [{"Scalar": USIZE}] * 3,
            "Expected three usize inputs to scrypt Parameters::new")
    owner = constructor["item_meta"]["name"][1]["Impl"]["Ty"]
    owner_type = resolve(owner["skip_binder"], types)
    require(owner["kind"] == "InherentImplBlock" and
            name(crate.data["type_decls"][owner_type["Adt"]["id"]]) == PARAMETERS,
            "Expected inherent scrypt Parameters::new")
    statements = function_code(constructor)

    def tree(decisions, indent):
        interpreter = Constructor(crate, decisions, traits)
        try:
            require(interpreter.run(statements) == "Return" and next(interpreter.choices, None) is None,
                    "Unresolved scrypt constructor control flow")
        except PendingGuard as guard:
            require(len(decisions) < 16, "Scrypt constructor exceeded its finite decision tree")
            return [f"{indent}if {guard.args[0]} then", *tree((*decisions, True), indent + "  "),
                    f"{indent}else", *tree((*decisions, False), indent + "  ")]
        match interpreter.locals[0]:
            case ((result, "Ok"), (fields,)) if result == RESULT and len(fields) == 5:
                return [f"{indent}.ok ⟨{', '.join(fields)}⟩"]
            case ((result, "Err"), (((error, variant), ()),)) if result == RESULT and error == SCRYPT_ERROR:
                variants = {"InvalidParameters": "invalidParameters", "MemorySize": "memorySize"}
                require(variant in variants, "Unexpected scrypt constructor error")
                return [f"{indent}.error .{variants[variant]}"]
        raise ValueError("Expected scrypt constructor to return a Parameters result")

    return "\n".join([
        "", "namespace Abc.Refine.Scrypt.Source", "",
        "inductive ParametersError where", "  | invalidParameters", "  | memorySize", "  deriving DecidableEq", "",
        "def sourceParametersNew (cost r parallel : Nat) : Except ParametersError DeriveParameters :=",
        *tree((), "  "), "", "end Abc.Refine.Scrypt.Source", "",
    ])
