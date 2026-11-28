"""Build compact Lean terms from symbolic execution of portable AES LLBC."""

from dataclasses import dataclass

from block_llbc import Cell, Crate, Execution, Ref, Scalar, array, byte, pack, require, tuple_, unpack


@dataclass(frozen=True)
class Term:
    index: int


def lean(value):
    if isinstance(value, Term):
        return f"_v{value.index}"
    if isinstance(value, int):
        return f"{value}#8"
    return str(value)


class Graph:
    def __init__(self):
        self.terms = {}

    def emit(self, operation, args):
        token = (operation, tuple(args))
        return Scalar("U8", self.terms.setdefault(token, Term(len(self.terms))))

    def bindings(self):
        for (op, args), output in self.terms.items():
            if op in {"<<<", ">>>", "rotateLeft"}:
                left, shift = args
                body = (f"({lean(left)}).rotateLeft {shift}" if op == "rotateLeft"
                        else f"({lean(left)} {op} {shift})")
            elif op in {"^^^", "&&&", "|||", "-"}:
                left, right = map(lean, args)
                body = f"({left} {op} {right})"
            else:
                body = " ".join([op, *(f"({lean(value)})" for value in args)])
            yield f"  let {lean(output)} : Byte := {body}"


BYTE_FUNCTIONS = {
    "mul_x": "Aes256.mulX", "square": "Aes256.square", "mul": "mul", "inverse": "inverse",
    "sbox": "sbox", "inverse_sbox": "inverseSbox",
}


def byte_hooks(crate):
    def make(name):
        return lambda execution, *args: execution.emit(name, [byte(value) for value in args])
    return {crate.function(rust): make(lean_name) for rust, lean_name in BYTE_FUNCTIONS.items()}


def byte_model(crate, hooks):
    for rust, arguments in (("mul", ["a", "b"]), ("inverse", ["x"]), ("sbox", ["x"]), ("inverse_sbox", ["y"])):
        graph = Graph()
        result = Execution(crate, graph.emit, hooks).invoke(crate.function(rust), [Scalar("U8", x) for x in arguments])
        names = " ".join(arguments)
        yield "\n".join([f"def {BYTE_FUNCTIONS[rust]} ({names} : Byte) : Byte :=", *graph.bindings(),
                         f"  {lean(byte(result))}"])


def word_term(values):
    return "(word " + " ".join(f"({lean(value)})" for value in values) + ")"


def select_nat(values, selector):
    return "\n".join([f"  match {selector}.val with", *(f"  | {i} => {value}" for i, value in enumerate(values[:-1])),
                      f"  | _ => {values[-1]}"])


def state_term(values):
    require(len(values) == 16, "Expected a complete AES state")
    return select_nat([word_term(values[i:i + 4]) for i in range(0, 16, 4)], "column")


def shift_model(crate, hooks):
    for suffix, direction in (("Forward", 1), ("Backward", 3)):
        graph = Graph()
        reference = Ref(Cell(array(Scalar("U8", f"state {i // 4} {i % 4}") for i in range(16))))
        result = Execution(crate, graph.emit, hooks).invoke(crate.function("shift_rows"),
                                                             [reference, Scalar("Usize", direction)])
        require(result == (), "Expected a mutable AES ShiftRows function")
        yield "\n".join([f"def shiftRows{suffix} (state : State) (column : Fin 4) : Word :=",
                         *graph.bindings(), state_term([byte(cell.value) for cell in reference.cell.value])])


def xor(graph, left, right):
    return graph.emit("^^^", [byte(left), byte(right)])


def mix(graph, column):
    args = [byte(value) for value in column]
    return [graph.emit(f"mix[{row}]", args) for row in range(4)]


def inverse_mix(graph, column):
    a, b, c, d = column
    def times_x(value):
        return graph.emit("Aes256.mulX", [byte(value)])
    even, odd = times_x(times_x(xor(graph, a, c))), times_x(times_x(xor(graph, b, d)))
    return mix(graph, [xor(graph, value, adjust) for value, adjust in zip(column, [even, odd, even, odd])])


def mix_hook(graph):
    def apply(_, column):
        require(isinstance(column, Ref) and len(column.cell.value) == 4, "Expected an AES MixColumns input")
        data = column.cell.value
        for cell, value in zip(data, mix(graph, [item.value for item in data]), strict=True):
            cell.value = value
        return ()
    return apply


def symbolic_bytes(name, count):
    return [Scalar("U8", f"{name}[{index}]") for index in range(count)]


def rounds(decrypt):
    if decrypt:
        yield "addKey", 14
        for round_ in reversed(range(14)):
            yield "shift", 3
            yield "sub", "inverseSbox"
            yield "addKey", round_
            if round_ != 0:
                yield "mix", True
    else:
        yield "addKey", 0
        for round_ in range(1, 15):
            yield "sub", "sbox"
            yield "shift", 1
            if round_ != 14:
                yield "mix", False
            yield "addKey", round_


def replay_rounds(graph, operations, keys, state, shifts):
    for operation, argument in operations:
        if operation == "addKey":
            state = [xor(graph, a, b) for a, b in zip(state, keys[16 * argument:16 * (argument + 1)])]
        elif operation == "sub":
            state = [graph.emit(argument, [byte(value)]) for value in state]
        elif operation == "shift":
            state = [state[index] for index in shifts[argument]]
        else:
            combine = inverse_mix if argument else mix
            state = [value for c in range(4) for value in combine(graph, state[4 * c:4 * c + 4])]
    return state


def check_block_driver(crate, hooks, decrypt):
    graph = Graph()
    executor = Execution(crate, graph.emit, {**hooks, crate.function("mix_column"): mix_hook(graph)})
    initial = symbolic_bytes("input", 16)
    keys = symbolic_bytes("keys", 240)
    structure = Ref(Cell(tuple_([array(pack(keys[i:i + 4]) for i in range(0, len(keys), 4))])))
    data = Ref(Cell(array(initial)))
    shifts = {}
    for direction in (1, 3):
        seed = [Scalar("U8", f"index_{i}") for i in range(16)]
        probe = Ref(Cell(array(seed)))
        executor.invoke(crate.function("shift_rows"), [probe, Scalar("Usize", direction)])
        shifts[direction] = [seed.index(value.value) for value in probe.cell.value]
    function = "decrypt" if decrypt else "encrypt"
    result = executor.invoke(crate.function(function), [structure, data])
    expected = replay_rounds(graph, rounds(decrypt), keys, initial, shifts)
    require(result == () and [item.value for item in data.cell.value] == expected,
            f"Rust AES {function} differs from its whole-block symbolic round composition")


def check_schedule(crate, hooks):
    graph = Graph()
    initial = symbolic_bytes("key", 32)
    execution = Execution(crate, graph.emit, hooks)
    result = execution.invoke(crate.function("new"), [Ref(Cell(array(initial)))])
    words = [initial[i:i + 4] for i in range(0, len(initial), 4)]
    rcon = Scalar("U8", 1)
    zeros = [Scalar("U8", 0)] * 3
    for index in range(8, 60):
        previous = words[-1]
        if index % 8 == 0:
            rotated = previous[1:] + previous[:1]
            transformed = [xor(graph, graph.emit("sbox", [byte(x)]), y) for x, y in zip(rotated, [rcon, *zeros])]
            rcon = graph.emit("Aes256.mulX", [byte(rcon)])
        elif index % 8 == 4:
            transformed = [graph.emit("sbox", [byte(x)]) for x in previous]
        else:
            transformed = previous
        words.append([xor(graph, x, y) for x, y in zip(words[index - 8], transformed)])
    require(isinstance(result, tuple) and len(result) == 1
            and [list(unpack(value.value)) for value in result[0].value] == words,
            "Rust AES new differs from its complete symbolic key expansion")


def driver_model(decrypt):
    name = "decrypt" if decrypt else "encrypt"
    functions = "shift sub mix" if decrypt else "sub shift mix"
    header = (f"def {name}Using ({functions} : State → State) (addKey : State → State → State)\n"
              "    (keys : Schedule) (state : State) : State :=")
    lines = [header]
    previous = "state"
    for index, (operation, argument) in enumerate(rounds(decrypt)):
        key = f"(keys {argument}) " if operation == "addKey" else ""
        current = f"s{index}"
        lines.append(f"  let {current} := {operation} {key}{previous}")
        previous = current
    return "\n".join([*lines, f"  {previous}"])


BLOCK_MODEL = """def addRoundKey (key state : State) : State := fun column row => state column row ^^^ key column row

def subBytes (state : State) : State := fun column row => sbox (state column row)

def inverseSubBytes (state : State) : State := fun column row => inverseSbox (state column row)

def mixColumn (input : Word) : Word :=
  let (a, b, c, d) := Aes256.mixColumn (input 0) (input 1) (input 2) (input 3)
  word a b c d

def inverseMixColumn (input : Word) : Word :=
  let a := input 0
  let b := input 1
  let c := input 2
  let d := input 3
  let even := Aes256.mulX (Aes256.mulX (a ^^^ c))
  let odd := Aes256.mulX (Aes256.mulX (b ^^^ d))
  mixColumn (word (a ^^^ even) (b ^^^ odd) (c ^^^ even) (d ^^^ odd))

def mixColumns (state : State) : State := fun column => mixColumn (state column)

def inverseMixColumns (state : State) : State := fun column => inverseMixColumn (state column)

private def getWord (words : List Word) (index : Nat) : Word := words[index]?.getD (fun _ => 0)

private def wordXor (x y : Word) : Word := fun i => x i ^^^ y i

def expand (timesX box : Byte → Byte) : Nat → List Word → Byte → List Word
  | 0, words, _ => words
  | count + 1, words, rcon =>
    let index := words.length
    let previous := getWord words (index - 1)
    let subPrevious := fun i => box (previous i)
    let subRotated := fun (i : Fin 4) => box (previous ⟨(i.val + 1) % 4, by omega⟩)
    let transformed :=
      if index % 8 = 0 then wordXor subRotated (word rcon 0 0 0)
      else if index % 8 = 4 then subPrevious
      else previous
    expand timesX box count (words ++ [wordXor (getWord words (index - 8)) transformed])
      (if index % 8 = 0 then timesX rcon else rcon)

def scheduleUsing (timesX box : Byte → Byte) (key : Key) : Schedule :=
  let words := expand timesX box 52 (List.ofFn key) 1
  fun round column => getWord words (4 * round.val + column.val)

def schedule (key : Key) : Schedule := scheduleUsing Aes256.mulX sbox key"""


HEADER = """import Aes256Llbc

namespace Abc.Extracted.Aes256Blocks

abbrev Byte := BitVec 8
abbrev Word := Fin 4 → Byte
abbrev State := Fin 4 → Word
abbrev Key := Fin 8 → Word
abbrev Schedule := Fin 15 → State

def word (a b c d : Byte) (row : Fin 4) : Byte :=
  match row.val with
  | 0 => a
  | 1 => b
  | 2 => c
  | _ => d"""


def translate_blocks(artifact, target):
    crate = Crate(artifact, target)
    hooks = byte_hooks(crate)
    # Validate the complete symbolic outputs before emitting the compact models.
    check_schedule(crate, hooks)
    check_block_driver(crate, hooks, False)
    check_block_driver(crate, hooks, True)
    definitions = [*byte_model(crate, hooks), *shift_model(crate, hooks), BLOCK_MODEL,
                   driver_model(False), driver_model(True),
                   "def encrypt := encryptUsing subBytes shiftRowsForward mixColumns addRoundKey",
                   "def decrypt := decryptUsing shiftRowsBackward inverseSubBytes inverseMixColumns addRoundKey"]
    return "\n\n".join([HEADER, *definitions, "end Abc.Extracted.Aes256Blocks\n"])
