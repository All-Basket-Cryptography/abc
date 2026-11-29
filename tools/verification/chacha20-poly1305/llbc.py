"""Replay pinned AEAD LLBC and check its public and transcript data flow."""

from dataclasses import dataclass

from tools.verification.keccak.llbc import Cell, Crate, Product, Ref, Scalar, array, code, name, require, uint
from tools.verification.pbkdf2.llbc import (OPTION, RESULT, Iterator, PbkdfCrate, PbkdfExecution, Variant,
                                           freeze, payload, ref, result, variant)


AEAD = "abc_chacha20_poly1305"
ERROR = (AEAD, "Error")
SELECTION = ["crate::seal_in_place", "crate::open_in_place"]
KEY, NONCE, AAD, DATA = ("key",), ("nonce",), ("aad",), ("data",)
TAG_BYTES = 16
POLY_KEY_BYTES = 32
COUNTER_ERROR = ("abc_chacha20", "CounterExhausted")


@dataclass(frozen=True)
class Closure:
    type_id: int


def byte(value):
    return Scalar("U8", value)


def tag_bytes(source):
    return array(byte(("tagByte", source, i)) for i in range(TAG_BYTES))


class AeadCrate(PbkdfCrate):
    def __init__(self, artifact, target):
        self.data = artifact["translated"]
        (target_info,) = self.data["target_information"]
        require(artifact["charon_version"] == "0.1.254" and artifact["has_errors"] is False
                and self.data["crate_name"] == AEAD and self.data["options"]["start_from"] == SELECTION
                and target_info["key"] == target and target_info["value"]["target_pointer_size"] == 8,
                "Expected pinned 64-bit ChaCha20-Poly1305 LLBC for seal and open")
        self.constants, self.types, self.trait_refs = {}, {}, {}
        self.collect_constants(self.data)
        self.collect_types(self.data)

    def collect_types(self, item):
        if isinstance(item, dict):
            match item:
                case {"Value": [index, {"trait_decl_ref": _} as trait]}:
                    self.trait_refs[index] = trait
                case {"Value": [index, ({"Adt": _} | {"Scalar": _}) as ty]}:
                    self.types[index] = ty
            for child in item.values():
                self.collect_types(child)
        elif isinstance(item, list):
            for child in item:
                self.collect_types(child)

    def declaration(self, section, suffix):
        (entry,) = [item for item in self.data[section] if item and item["item_meta"]["is_local"]
                    and name(item) == (AEAD, suffix) and len(item["item_meta"]["name"]) == 2]
        return entry

    def global_value(self, index):
        entry = self.data["global_decls"][index]
        label = name(entry)
        require(entry["item_meta"]["is_local"], "Unexpected imported ChaCha20-Poly1305 constant")
        if label == (AEAD, "MAX_MESSAGE_BYTES"):
            return self.literal(entry["value"])
        require(label == (AEAD, "add_padded", "ZERO"), "Unknown ChaCha20-Poly1305 constant")
        return array(self.literal(value) for value in self.raw(entry["value"])["Array"])

    def callee(self, call):
        label, widths = Crate.callee(self, call)
        declaration = self.data["fun_decls"][call["func"]["Regular"]["kind"]["Fun"]]
        member = declaration["item_meta"]["name"]
        if label[0] == "abc_poly1305" or label == ("core", "num", "to_le_bytes"):
            receiver = member[1 if label[0] == "abc_poly1305" else 2]["Impl"]["Ty"]
            receiver = self.type_(receiver["skip_binder"])
            if label[0] == "abc_poly1305":
                require(name(self.data["type_decls"][receiver["Adt"]["id"]]) == ("abc_poly1305", "Poly1305"),
                        "Expected the portable Poly1305 state provider")
            else:
                require(receiver == {"Scalar": {"Integer": {"Unsigned": "U64"}}}, "Expected an AEAD u64 length")
        return label, widths

    def map_error_method(self, call, closure):
        trait_refs = call["func"]["Regular"]["generics"]["trait_refs"]
        for raw in trait_refs:
            trait = raw["Value"][1] if "Value" in raw else self.trait_refs[raw["Deduplicated"]]
            trait_id = trait["trait_decl_ref"]["skip_binder"]["id"]
            if name(self.data["trait_decls"][trait_id]) != ("core", "ops", "function", "FnOnce"):
                continue
            implementation = self.data["trait_impls"][trait["kind"]["TraitImpl"]["id"]]
            first = implementation["impl_trait"]["generics"]["types"][0]
            require(self.type_(first)["Adt"]["id"] == closure.type_id, "AEAD error closure type differs from its impl")
            (method,) = implementation["methods"]
            declaration = self.data["fun_decls"][method["skip_binder"]["id"]]
            require(declaration["item_meta"]["is_local"] and name(declaration)[-1] == "call_once",
                    "Expected a checked local AEAD error closure")
            return declaration
        raise ValueError("Missing the concrete FnOnce implementation for AEAD error mapping")


def widened_bits(operation, left, right):
    require(isinstance(left, Scalar) and isinstance(right, Scalar) and left.kind == right.kind == "U8",
            "Expected bytewise AEAD tag operations")
    return byte((operation, left.value, right.value))


class AeadExecution(PbkdfExecution):
    def __init__(self, crate, args, *, decisions=(), length_ok=True, fail_counter=None, events=None):
        super().__init__(crate, args, decisions=decisions)
        self.length_ok = length_ok
        self.fail_counter = fail_counter
        if events is not None:
            self.events = events

    def run(self, instructions, depth=1):
        return super().run(instructions, depth)

    def run_decl(self, declaration):
        signature = declaration["signature"]
        require(signature["abi"] == "Rust" and not signature["is_unsafe"] and not signature["is_variadic"],
                "Expected a safe Rust ChaCha20-Poly1305 declaration")
        body = declaration["body"]["Structured"]
        require(body["locals"]["arg_count"] == len(self.locals), "Unexpected AEAD symbol inputs")
        return self.run(code(body["body"]))

    def child(self, declaration, args):
        model = AeadExecution(self.crate, args, length_ok=self.length_ok, fail_counter=self.fail_counter, events=self.events)
        require(model.run_decl(declaration) == "Return", "AEAD helper did not return normally")
        return model.locals[0].value

    def convert_error(self, error):
        require(isinstance(error, Variant) and error.type_ == ERROR, "Unexpected AEAD residual error")
        return error

    def rvalue(self, node):
        match node:
            case {"BinaryOp": ["Ne", left, right]}:
                return ("Ne", self.operand(left), self.operand(right))
            case {"BinaryOp": [("BitOr" | "BitXor") as op, left, right]}:
                return widened_bits("or" if op == "BitOr" else "xor", self.operand(left), self.operand(right))
            case {"BinaryOp": [({"Rem": "Panic"} | {"Sub": "Panic"}) as operator, left, right]}:
                lhs, rhs = self.operand(left), self.operand(right)
                require(lhs.kind == rhs.kind == "Usize", "Expected AEAD padding arithmetic over usize")
                (op,) = operator
                return Scalar("Usize", (op.lower(), lhs.value, rhs.value))
            case {"Aggregate": [{"Adt": [{"id": index, "builtin": None}, None, None]}, []]}:
                declaration = self.crate.data["type_decls"][index]
                require(declaration["item_meta"]["is_local"] and name(declaration)[0] == AEAD
                        and declaration["kind"] == {"Struct": []}, "Expected a capture-free AEAD error closure")
                return Closure(index)
            case _:
                return super().rvalue(node)

    def call(self, call):
        callee, widths = self.crate.callee(call)
        args = [self.operand(arg) for arg in call["args"]]
        match callee, widths, args:
            case ("abc_chacha20_poly1305", "check_length"), [], [length]:
                self.events.append(("guard", length))
                value = result() if self.length_ok else result(variant(ERROR, "MessageTooLong"), failure=True)
            case ("abc_chacha20_poly1305", ("authenticate" | "add_padded") as method), [], values:
                value = self.child(self.crate.declaration("fun_decls", method), values)
            case ("abc_chacha20", "apply_keystream"), [], [key, nonce, counter, Ref() as buffer]:
                if self.stream_write(freeze(key), freeze(nonce), uint(counter, "U32"), buffer):
                    value = result()
                else:
                    value = result(COUNTER_ERROR, failure=True)
            case ("core", "result", "map_err"), [], [Variant(type_=kind, name=arm) as res, Closure() as closure] if kind == RESULT:
                method = self.crate.map_error_method(call, closure)
                if arm == "Err":
                    error = payload(res, RESULT, "Err")
                    require(error == COUNTER_ERROR, "Expected a ChaCha20 counter error")
                    converted = self.child(method, [closure, Product(tuple(array([error])))])
                    value = result(converted, failure=True)
                else:
                    require(arm == "Ok", "Unsupported AEAD map_err input")
                    value = res
            case ("core", "array", "repeat"), [width], [initial] if 0 <= width <= POLY_KEY_BYTES:
                value = array([initial] * width)
            case ("abc_poly1305", "new"), [], [key]:
                self.events.append(("polyStart", freeze(key)))
                value = ("poly", freeze(key), ())
            case ("abc_poly1305", "update"), [], [Ref() as state, Ref() as chunk]:
                domain, key, prefix = state.cell.value
                require(domain == "poly", "Expected active AEAD Poly1305 state")
                self.events.append(("polyUpdate", state.cell.value, freeze(chunk)))
                state.cell.value = (domain, key, (*prefix, freeze(chunk)))
                value = ()
            case ("abc_poly1305", "finalize"), [], [("poly", _, _) as context]:
                self.events.append(("polyFinish", context))
                value = tag_bytes(context)
            case ("core", "num", "to_le_bytes"), [], [Scalar("U64", length)]:
                value = array(byte(("encode64le", length, i)) for i in range(8))
            case ("core", "slice", "iter"), [], [Ref(Cell(list() as cells))]:
                value = Iterator("slice", cells)
            case ("core", "iter", "traits", "iterator", "Iterator", "zip"), [], [Iterator("slice", left), Ref(Cell(list() as right))]:
                value = Iterator("tagZip", iter(zip(left, right)))
            case ("core", "iter", "adapters", "zip", "next"), [], [Ref(Cell(Iterator("tagZip", items)))]:
                item = next(items, None)
                value = (variant(OPTION, "Some", Product(tuple(array(map(Ref, item)))))
                         if item is not None else variant(OPTION, "None"))
            case ("core", "ops", "bit", "bitxor"), [], [Ref(Cell(left)), Ref(Cell(right))]:
                value = widened_bits("xor", left, right)
            case ("core", "hint", "black_box"), [], [Scalar("U8", _) as value]:
                self.events.append(("tagDifference", value))
            case _:
                return super().call(call)
        self.place(call["dest"]).value = value

    def stream_write(self, key, nonce, counter, buffer):
        input_ = freeze(buffer)
        self.events.append(("stream", key, nonce, counter, input_))
        if counter == self.fail_counter:
            return False
        stream = ("streamResult", key, nonce, counter, input_)
        if isinstance(buffer.cell.value, list):
            buffer.cell.value = array(byte(("streamByte", stream, index)) for index in range(len(input_)))
        else:
            buffer.cell.value = stream
        return True


def returned(execution, arm):
    return payload(execution.locals[0].value, RESULT, arm)


def failure(execution, label):
    require(returned(execution, "Err") == variant(ERROR, label), f"Unexpected AEAD {label} error path")


def payload_limit(crate):
    expression = Scalar("Usize", "length")
    valid = AeadExecution(crate, [expression], decisions=[False])
    invalid = AeadExecution(crate, [expression], decisions=[True])
    require(valid.run_function("check_length") == invalid.run_function("check_length") == "Return" and
            returned(valid, "Ok") == () and not valid.events and not invalid.events, "Unexpected AEAD length guard effect")
    failure(invalid, "MessageTooLong")
    (((op, input_, bound), decision),) = valid.tests
    require((op, input_, decision) == ("Gt", Scalar("U64", "length"), False)
            and invalid.tests == [((op, input_, bound), True)], "Unexpected AEAD length guard data flow")
    return uint(bound, "U64")


def pad(input_):
    length = ("length", input_)
    width = Scalar("Usize", ("rem", ("sub", 16, ("rem", length, 16)), 16))
    return ("prefix", (byte(0),) * 16, width)


def encoded_length(input_):
    return tuple(byte(("encode64le", ("length", input_), index)) for index in range(8))


def authentication_flow(ciphertext):
    zeros = (byte(0),) * POLY_KEY_BYTES
    stream = ("streamResult", KEY, NONCE, 0, zeros)
    poly_key = tuple(byte(("streamByte", stream, index)) for index in range(POLY_KEY_BYTES))
    chunks = [AAD, pad(AAD), ciphertext, pad(ciphertext), encoded_length(AAD), encoded_length(ciphertext)]
    events = [("stream", KEY, NONCE, 0, zeros), ("polyStart", poly_key)]
    for index, chunk in enumerate(chunks):
        events.append(("polyUpdate", ("poly", poly_key, tuple(chunks[:index])), chunk))
    context = ("poly", poly_key, tuple(chunks))
    events.append(("polyFinish", context))
    return events, freeze(tag_bytes(context))


def check_authenticate(crate):
    events, tag = authentication_flow(DATA)
    for fail in (0, None):
        run = AeadExecution(crate, [ref(v) for v in (KEY, NONCE, AAD, DATA)], fail_counter=fail)
        require(run.run_function("authenticate") == "Return", "AEAD authentication did not return")
        if fail is not None:
            require(run.events == events[:1], "AEAD Poly1305 ran after counter-zero key setup failed")
            failure(run, "MessageTooLong")
        else:
            require(run.events == events and freeze(returned(run, "Ok")) == tag,
                    "AEAD Poly1305 transcript framing, counter-zero key or returned tag changed")


def check_public(crate):
    stage = ("guard", Scalar("Usize", ("length", DATA)))
    stream = ("stream", KEY, NONCE, 1, DATA)
    changed = ("streamResult", KEY, NONCE, 1, DATA)

    def run(method, output, trace, *, error=None, key_tag=None, diff=None, choice=None, **kwargs):
        args = [ref(v) for v in (KEY, NONCE, AAD, DATA)]
        if method == "open_in_place":
            args.append(ref(tag_bytes("expected")))
        done = AeadExecution(crate, args, decisions=() if choice is None else [choice], **kwargs)
        require(done.run_function(method) == "Return", f"AEAD {method} did not return")
        expected_branch = [] if choice is None else [(("Ne", diff, byte(0)), choice)]
        require(done.tests == expected_branch, "AEAD tag comparison is not a full XOR/OR fold followed by comparison to zero")
        require(done.events == trace and freeze(args[3]) == output,
                f"AEAD {method} changed the authentication and payload mutation order")
        require(tuple(map(freeze, args[:3])) == (KEY, NONCE, AAD), "AEAD changed a read-only input")
        if error is not None:
            failure(done, error)
        else:
            value = freeze(returned(done, "Ok"))
            require(value == (() if key_tag is None else key_tag), f"AEAD {method} returned the wrong result")

    for method in ("seal_in_place", "open_in_place"):
        run(method, DATA, [stage], error="MessageTooLong", length_ok=False)

    auth, tag = authentication_flow(changed)
    run("seal_in_place", DATA, [stage, stream], error="MessageTooLong", fail_counter=1)
    run("seal_in_place", changed, [stage, stream, auth[0]], error="MessageTooLong", fail_counter=0)
    run("seal_in_place", changed, [stage, stream, *auth], key_tag=tag)

    auth, tag = authentication_flow(DATA)
    run("open_in_place", DATA, [stage, auth[0]], error="MessageTooLong", fail_counter=0)
    diff = byte(0)
    for actual, expected in zip(tag, freeze(tag_bytes("expected")), strict=True):
        diff = widened_bits("or", diff, widened_bits("xor", actual, expected))
    trace = [stage, *auth, ("tagDifference", diff)]
    run("open_in_place", DATA, trace, error="AuthenticationFailed", diff=diff, choice=True)
    run("open_in_place", DATA, [*trace, stream], error="MessageTooLong", diff=diff, choice=False, fail_counter=1)
    run("open_in_place", changed, [*trace, stream], diff=diff, choice=False)
