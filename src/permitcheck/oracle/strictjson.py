"""The oracle's strict JSON profile (docs/wire-model.md §3, rules P-1…P-9).

This is one of **two independent implementations** of the profile. The
reference gateway has its own hand-written scanner (``permitlayer.strict_json``);
this one deliberately takes a different route: the standard library's ``json``
decoder, constrained by hooks and surrounded by explicit checks. A shared
corpus test keeps the two in agreement (tests/independence).

What the standard decoder would accept, and how each leniency is closed:

    duplicate member names        object_pairs_hook rejects        P-4
    NaN / Infinity / -Infinity    parse_constant rejects           P-5
    1e400 -> inf                  parse_float rejects              P-6
    integers beyond 2**53-1       parse_int rejects                P-6
    escaped lone surrogates       post-parse walk rejects          P-3
    deep nesting (RecursionError) explicit pre-scan rejects        P-7
    UTF-16/32 auto-detection      bytes are decoded here, strictly P-1
    a leading BOM                 rejected before decoding         P-2
    trailing data                 raw_decode + explicit check      P-9
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

MAX_DEPTH = 64
MAX_MEMBERS = 1024
MAX_ITEMS = 10_000
MAX_STRING_BYTES = 1024 * 1024
MAX_SAFE_INTEGER = 2**53 - 1

_WS = " \t\n\r"
_SURROGATE = re.compile("[\ud800-\udfff]")


class ProfileError(ValueError):
    """The bytes violate the strict profile. ``rule`` names the P-rule."""

    def __init__(self, rule: str, message: str) -> None:
        super().__init__(f"{rule}: {message}")
        self.rule = rule


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(pairs) > MAX_MEMBERS:
        raise ProfileError("P-8", "object has more than 1,024 members")
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ProfileError("P-4", "duplicate member name")
        obj[key] = value
    return obj


def _float(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise ProfileError("P-6", "number overflows an IEEE-754 double")
    return value


def _int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:  # more digits than the interpreter will convert
        raise ProfileError("P-6", "integer literal outside the safe range") from exc
    if abs(value) > MAX_SAFE_INTEGER:
        raise ProfileError("P-6", "integer literal outside the safe range")
    return value


def _constant(text: str) -> Any:
    raise ProfileError("P-5", f"non-standard token {text}")


_DECODER = json.JSONDecoder(
    object_pairs_hook=_pairs, parse_float=_float, parse_int=_int, parse_constant=_constant, strict=True
)


def _check_depth(text: str) -> None:
    # Cheap exit: a document cannot nest deeper than it has opening brackets.
    if text.count("[") + text.count("{") <= MAX_DEPTH:
        return
    depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise ProfileError("P-7", "nesting deeper than 64")
        elif ch in "]}":
            depth -= 1


def _check_string(text: str) -> None:
    if _SURROGATE.search(text):
        raise ProfileError("P-3", "escaped lone surrogate")
    if len(text) * 4 > MAX_STRING_BYTES and len(text.encode("utf-8")) > MAX_STRING_BYTES:
        raise ProfileError("P-8", "string longer than 1 MiB")


def _walk(value: Any) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            _check_string(item)
        elif isinstance(item, list):
            if len(item) > MAX_ITEMS:
                raise ProfileError("P-8", "array has more than 10,000 elements")
            stack.extend(item)
        elif isinstance(item, dict):
            for key, member in item.items():
                _check_string(key)
                stack.append(member)


def strict_loads(raw: bytes) -> Any:
    """Decode exactly one JSON value under the strict profile, or raise :class:`ProfileError`."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ProfileError("P-2", "leading byte order mark")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ProfileError("P-1", "invalid UTF-8") from exc
    _check_depth(text)
    start = 0
    while start < len(text) and text[start] in _WS:
        start += 1
    if start == len(text):
        raise ProfileError("P-9", "no JSON value")
    try:
        value, end = _DECODER.raw_decode(text, start)
    except ProfileError:
        raise
    except RecursionError as exc:
        raise ProfileError("P-7", "nesting too deep") from exc
    except ValueError as exc:
        raise ProfileError("P-9", "not a JSON value") from exc
    if text[end:].strip(_WS):
        raise ProfileError("P-9", "data after the JSON value")
    _walk(value)
    return value
