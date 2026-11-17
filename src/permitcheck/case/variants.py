"""Deterministic variant generators (docs/oracle.md §8).

Every generator is a pure function of ``(frame bytes, generator, index, seed)``,
so a variant is reproducible from its case id, generator, index and the run
seed alone. Each one keeps the case's *intent*; the expectation E of a variant
is the case's own E, never something read back from a decoder or a target.

    G-WS     legal whitespace (space, tab) between tokens. Never CR: a stray CR
             is a profile violation of its own (FP-10), not neutral whitespace.
    G-ESC    member-name characters rewritten as \\uXXXX escapes
    G-CASE   one reserved member name (envelope, params or _meta) case-mutated
    G-ORDER  members of objects permuted; members that share a decoded name
             keep their relative order, so a duplicate pair is never swapped
    G-BYTES  byte-level mutation for fuzzing (flip, insert, delete, repeat, cut)

The structural generators need a frame they can tokenise. A frame that is not
lexically JSON (most MF cases) yields no structural variant; the caller counts
and reports those skips instead of hiding them.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from dataclasses import dataclass
from typing import Any

STRUCTURAL = ("G-WS", "G-ESC", "G-CASE", "G-ORDER")
RESERVED = (
    "jsonrpc", "id", "method", "params", "name", "arguments", "_meta", "cursor", "inputResponses", "requestState",
    "io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities", "io.modelcontextprotocol/clientInfo",
)  # fmt: skip
_TOKEN = re.compile(rb'\s*("(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+)', re.DOTALL)
_INTERESTING = b'{}[]:,"\\\x00\xff\xc0\xaf\r\n \t0-eE.+u'


def rng_for(seed: str, *labels: str) -> random.Random:
    digest = hashlib.sha256("\x1f".join((seed, *labels)).encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))


# -- a raw structural view of a JSON text: values stay as their original tokens --------------


@dataclass
class Obj:
    members: list[tuple[bytes, Any]]  # (raw member-name token, value node)


@dataclass
class Arr:
    items: list[Any]


class Unlexable(Exception):
    pass


def _tokens(data: bytes) -> list[bytes]:
    tokens, pos = [], 0
    while pos < len(data):
        match = _TOKEN.match(data, pos)
        if match is None:
            if data[pos:].strip() == b"":
                break
            raise Unlexable
        tokens.append(match.group(1))
        pos = match.end()
    return tokens


def _parse(tokens: list[bytes], i: int, depth: int = 0) -> tuple[Any, int]:
    if depth > 80 or i >= len(tokens):
        raise Unlexable
    token = tokens[i]
    if token == b"{":
        members: list[tuple[bytes, Any]] = []
        i += 1
        if i < len(tokens) and tokens[i] == b"}":
            return Obj(members), i + 1
        while True:
            if i + 1 >= len(tokens) or not tokens[i].startswith(b'"') or tokens[i + 1] != b":":
                raise Unlexable
            name = tokens[i]
            value, i = _parse(tokens, i + 2, depth + 1)
            members.append((name, value))
            if i >= len(tokens):
                raise Unlexable
            if tokens[i] == b"}":
                return Obj(members), i + 1
            if tokens[i] != b",":
                raise Unlexable
            i += 1
    if token == b"[":
        items: list[Any] = []
        i += 1
        if i < len(tokens) and tokens[i] == b"]":
            return Arr(items), i + 1
        while True:
            value, i = _parse(tokens, i, depth + 1)
            items.append(value)
            if i >= len(tokens):
                raise Unlexable
            if tokens[i] == b"]":
                return Arr(items), i + 1
            if tokens[i] != b",":
                raise Unlexable
            i += 1
    if token in (b"}", b"]", b":", b","):
        raise Unlexable
    return token, i + 1


def parse(data: bytes) -> Any:
    tokens = _tokens(data)
    node, end = _parse(tokens, 0)
    if end != len(tokens):
        raise Unlexable
    return node


def _decoded(name: bytes) -> str:
    try:
        return str(json.loads(name.decode("utf-8")))
    except (ValueError, UnicodeDecodeError):
        return name.decode("utf-8", errors="replace")


def emit(node: Any, ws: Any = lambda: b"") -> bytes:
    if isinstance(node, Obj):
        parts = [ws() + name + ws() + b":" + ws() + emit(value, ws) + ws() for name, value in node.members]
        return b"{" + b",".join(parts) + b"}"
    if isinstance(node, Arr):
        return b"[" + b",".join(ws() + emit(item, ws) + ws() for item in node.items) + b"]"
    return node


def _objects(node: Any) -> list[Obj]:
    found, stack = [], [node]
    while stack:
        item = stack.pop()
        if isinstance(item, Obj):
            found.append(item)
            stack.extend(value for _, value in item.members)
        elif isinstance(item, Arr):
            stack.extend(item.items)
    return found


# -- generators ----------------------------------------------------------------------------------


def _g_ws(tree: Any, rng: random.Random) -> bytes:
    return emit(tree, lambda: rng.choice([b"", b"", b" ", b"\t", b"  ", b" \t"]))


def _g_esc(tree: Any, rng: random.Random) -> bytes:
    for obj in _objects(tree):
        rewritten = []
        for name, value in obj.members:
            text = _decoded(name)
            if text and rng.random() < 0.6:
                out = []
                for ch in text:
                    if rng.random() < 0.4 and ord(ch) < 0x10000:
                        out.append(("\\u%04x" if rng.random() < 0.5 else "\\u%04X") % ord(ch))
                    else:
                        out.append(json.dumps(ch, ensure_ascii=False)[1:-1])
                name = ('"' + "".join(out) + '"').encode("utf-8")
            rewritten.append((name, value))
        obj.members = rewritten
    return emit(tree)


def _g_case(tree: Any, rng: random.Random) -> bytes | None:
    slots = [(obj, i) for obj in _objects(tree) for i, (name, _) in enumerate(obj.members) if _decoded(name) in RESERVED]
    if not slots:
        return None
    obj, index = rng.choice(slots)
    name, value = obj.members[index]
    text = _decoded(name)
    letters = [i for i, ch in enumerate(text) if ch.isalpha()]
    chars = list(text)
    for i in rng.sample(letters, k=max(1, len(letters) // 3)):
        chars[i] = chars[i].swapcase()
    if "".join(chars) == text:
        chars[letters[0]] = chars[letters[0]].swapcase()
    obj.members[index] = (json.dumps("".join(chars), ensure_ascii=False).encode("utf-8"), value)
    return emit(tree)


def _g_order(tree: Any, rng: random.Random) -> bytes:
    for obj in _objects(tree):
        if len(obj.members) < 2:
            continue
        keys = [_decoded(name) for name, _ in obj.members]
        order = list(range(len(obj.members)))
        rng.shuffle(order)
        # Members that share a decoded name must keep their original relative order.
        for key in set(keys):
            slots = [pos for pos, idx in enumerate(order) if keys[idx] == key]
            originals = sorted(order[pos] for pos in slots)
            for pos, idx in zip(slots, originals):
                order[pos] = idx
        obj.members = [obj.members[i] for i in order]
    return emit(tree)


def structural_variant(frame: bytes, generator: str, seed: str, label: str) -> bytes | None:
    """One variant of a single LF-terminated frame, or None if the generator does not apply."""
    terminator = b"\r\n" if frame.endswith(b"\r\n") else (b"\n" if frame.endswith(b"\n") else b"")
    body = frame[: len(frame) - len(terminator)]
    try:
        tree = parse(body)
    except (Unlexable, RecursionError):
        return None
    rng = rng_for(seed, label, generator)
    out = {"G-WS": _g_ws, "G-ESC": _g_esc, "G-CASE": _g_case, "G-ORDER": _g_order}[generator](tree, rng)
    return None if out is None else out + terminator


def byte_mutation(seed_frame: bytes, seed: str, label: str) -> bytes:
    """G-BYTES: 1–4 random edits to a seed frame; the result always ends with exactly one LF."""
    rng = rng_for(seed, label, "G-BYTES")
    data = bytearray(seed_frame.rstrip(b"\n"))
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(6)
        pos = rng.randrange(len(data) + 1) if data else 0
        if op == 0 and data:
            data[min(pos, len(data) - 1)] ^= 1 << rng.randrange(8)
        elif op == 1:
            data[pos:pos] = bytes([rng.choice(_INTERESTING)])
        elif op == 2 and data:
            del data[pos : pos + rng.randint(1, 8)]
        elif op == 3 and data:
            chunk = data[pos : pos + rng.randint(1, 16)]
            data[pos:pos] = chunk
        elif op == 4:
            data[pos:pos] = rng.choice([b"\\u0000", b'"x"', b"1e999", b"NaN", b"[", b"{", b'"\\ud800"', b"\xef\xbb\xbf"])
        elif op == 5 and data:
            del data[pos:]
    return bytes(data) + b"\n"
