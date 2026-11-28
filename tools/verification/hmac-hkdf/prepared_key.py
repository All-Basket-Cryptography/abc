"""Lower the active HMAC fork and check that its SHA-256 clone copies all fields."""

import argparse
import json
from pathlib import Path

from tools.verification.keccak.llbc import Crate, code, function_code, name, require


SHA256 = ("abc_sha256", "Sha256")
HMAC = ("abc_hmac_sha256", "HmacSha256")
SHA_FIELDS = ("state", "block", "buffered", "length")
HMAC_FIELDS = ("inner", "outer")


class CloneCrate(Crate):
    def __init__(self, path, crate, target):
        artifact = json.loads(path.read_bytes())
        require(artifact["has_errors"] is False, "Charon reported errors in the prepared HMAC closure")
        self.data = artifact["translated"]
        self.version = artifact["charon_version"]
        targets = self.data["target_information"]
        require(self.data["crate_name"] == crate and len(targets) == 1 and
                targets[0]["key"] == target and targets[0]["value"]["target_pointer_size"] == 8,
                "Expected an x86-64 prepared HMAC closure")
        self.constants = {}
        self.collect_constants(self.data)

    def structure(self, path, fields):
        matches = [(index, declaration) for index, declaration in enumerate(self.data["type_decls"])
                   if declaration and name(declaration) == path]
        require(len(matches) == 1, f"Expected one declaration for {path}")
        index, declaration = matches[0]
        require(tuple(field["name"] for field in declaration["kind"]["Struct"]) == fields,
                f"Unexpected fields for {path}")
        return index


def cloned_fields(crate, statements, layout, fields, copy_call):
    """Interpret only the straight-line, shared-reference operations of a clone."""
    values = {1: fields}

    def place(node):
        match node["kind"]:
            case {"Local": index}:
                return values[index]
            case {"Projection": [inner, "Deref"]}:
                return place(inner)
            case {"Projection": [inner, {"Field": [None, index]}]}:
                source = place(inner)
                require(source == fields, "Expected a clone field of the original argument")
                return source[index]
            case _:
                raise ValueError("Unsupported LLBC clone projection")

    def operand(node):
        match node:
            case {"Move": source} | {"Copy": source}:
                return place(source)
            case _:
                raise ValueError("Unexpected LLBC clone operand")

    require(statements[-1] == "Return", "Expected the clone to return")
    for statement in statements[:-1]:
        match statement:
            case {"Assign": [dest, {"Ref": {"kind": "Shared", "place": source}}]}:
                value = place(source)
            case {"Assign": [dest, {"Use": [source, "Yes" | "No"]}]}:
                value = operand(source)
            case {"Assign": [dest, {"Aggregate": [{"Adt": [{"id": adt}, None, None]}, args]}]}:
                require(adt == layout and len(args) == len(fields), "Expected matching clone constructor")
                value = tuple(map(operand, args))
            case {"Call": {"call": call, "on_unwind": unwind}}:
                require(unwind is None or code(unwind) == ["UnwindResume"], "Unexpected clone unwind side effect")
                require(len(call["args"]) == 1, "Unexpected LLBC clone arity")
                value = operand(call["args"][0])
                copy_call(*crate.callee(call), value)
                dest = call["dest"]
            case _:
                raise ValueError(f"Unsupported LLBC clone statement {statement}")
        require(set(dest["kind"]) == {"Local"}, "The clone wrote into its input")
        values[dest["kind"]["Local"]] = value
    result = values[0]
    require(isinstance(result, tuple) and len(result) == len(fields) and set(result) <= set(fields),
            "The clone failed to construct its result")
    return result


def sha_clone(crate):
    sha_type = crate.structure(SHA256, SHA_FIELDS)

    def is_sha_clone(function):
        if name(function) != ("abc_sha256", "clone"):
            return False
        statements = function_code(function)
        final = statements[-2].get("Assign", [None, {}])[1]
        match final:
            case {"Aggregate": [{"Adt": [{"id": layout}, None, None]}, _]}:
                return layout == sha_type
            case _:
                return False

    matches = [entry for entry in crate.data["fun_decls"] if entry and is_sha_clone(entry)]
    require(len(matches) == 1, "Expected the concrete SHA-256 Clone implementation")

    def copy(callee, widths, field):
        match callee, widths, field:
            case ("core", "array", "clone"), [8], "state":
                pass
            case ("core", "array", "clone"), [64], "block":
                pass
            case ("core", "clone", "impls", "clone"), [], "buffered" | "length":
                pass
            case _:
                raise ValueError(f"Unexpected SHA-256 Clone primitive {callee} {widths} for {field}")

    require(cloned_fields(crate, function_code(matches[0]), sha_type, SHA_FIELDS, copy) == SHA_FIELDS,
            "SHA-256 Clone changed a state field")


def lean_module(hmac, sha, target):
    hmac = CloneCrate(hmac, HMAC[0], target)
    sha = CloneCrate(sha, SHA256[0], target)
    require(hmac.version == sha.version, "HMAC and SHA-256 extraction versions differ")
    sha_clone(sha)
    hmac_type = hmac.structure(HMAC, HMAC_FIELDS)
    declarations = [declaration for declaration in hmac.data["fun_decls"]
                    if declaration and name(declaration) == (HMAC[0], "fork")]
    require(len(declarations) == 1, "Expected the prepared-key fork")

    def copy(callee, widths, field):
        require(callee == ("abc_sha256", "clone") and not widths and field in HMAC_FIELDS,
                "Expected the checked SHA-256 Clone implementation in fork")

    inner, outer = cloned_fields(hmac, function_code(declarations[0]), hmac_type, HMAC_FIELDS, copy)
    return (
        "namespace Abc.Extracted.HmacPrepared\n\n"
        "set_option linter.unusedVariables false in\n"
        "def forkFields {State : Type} (inner outer : State) : State × State :=\n"
        f"  ({inner}, {outer})\n\n"
        "end Abc.Extracted.HmacPrepared\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hmac", type=Path)
    parser.add_argument("sha", type=Path)
    parser.add_argument("target", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        model = lean_module(args.hmac, args.sha, args.target)
        args.output.write_text(model, encoding="utf-8", newline="\n")
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
