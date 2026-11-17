"""Strict JSON profile for the gateway boundary (docs/wire-model.md §3, P-1…P-9).

A hand-written recursive-descent scanner. It does **not** use the ``json``
module: the gateway must not inherit that decoder's leniencies (duplicate
names, ``NaN``, ``1e400`` -> inf, lone surrogates, UTF-16 auto-detection,
unbounded recursion), and it must not share an implementation with the oracle
that judges it (THREAT_MODEL H-5). The oracle's profile is built the opposite
way, on a constrained ``json`` decoder; tests/independence compares the two.

Every limit is enforced while scanning, so hostile input is rejected before it
can cost memory or stack:

    P-1 strict UTF-8          P-4 no duplicate names     P-7 depth <= 64
    P-2 no BOM                P-5 no NaN / Infinity      P-8 size limits
    P-3 no lone surrogates    P-6 number range           P-9 exactly one value
"""

from __future__ import annotations

import re
from typing import Any

MAX_DEPTH = 64
MAX_MEMBERS = 1024
MAX_ITEMS = 10_000
MAX_STRING_BYTES = 1024 * 1024
MAX_SAFE_INTEGER = 2**53 - 1

_WHITESPACE = re.compile(r"[ \t\n\r]*")
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_PLAIN = re.compile(r'[^"\\\x00-\x1f]*')
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_SIMPLE = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_LITERALS = (("true", True), ("false", False), ("null", None))


class StrictJSONError(ValueError):
    """The input violates the strict profile. ``rule`` names the P-rule."""

    def __init__(self, rule: str, message: str) -> None:
        super().__init__(f"{rule}: {message}")
        self.rule = rule


class _Scanner:
    __slots__ = ("text", "pos", "end")

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.end = len(text)

    def skip(self) -> None:
        self.pos = _WHITESPACE.match(self.text, self.pos).end()  # type: ignore[union-attr]

    def value(self, depth: int) -> Any:
        if self.pos >= self.end:
            raise StrictJSONError("P-9", "unexpected end of input")
        ch = self.text[self.pos]
        if ch == '"':
            return self.string()
        if ch == "{":
            return self.object(depth + 1)
        if ch == "[":
            return self.array(depth + 1)
        if ch == "-" or "0" <= ch <= "9":
            return self.number()
        for word, constant in _LITERALS:
            if self.text.startswith(word, self.pos):
                self.pos += len(word)
                return constant
        if self.text.startswith(("NaN", "Infinity"), self.pos):
            raise StrictJSONError("P-5", "non-standard number token")
        raise StrictJSONError("P-9", "unexpected character")

    def object(self, depth: int) -> dict[str, Any]:
        if depth > MAX_DEPTH:
            raise StrictJSONError("P-7", "nesting deeper than 64")
        self.pos += 1
        result: dict[str, Any] = {}
        self.skip()
        if self.pos < self.end and self.text[self.pos] == "}":
            self.pos += 1
            return result
        while True:
            self.skip()
            if self.pos >= self.end or self.text[self.pos] != '"':
                raise StrictJSONError("P-9", "expected a member name")
            name = self.string()
            if name in result:
                raise StrictJSONError("P-4", "duplicate member name")
            if len(result) >= MAX_MEMBERS:
                raise StrictJSONError("P-8", "object has more than 1,024 members")
            self.skip()
            if self.pos >= self.end or self.text[self.pos] != ":":
                raise StrictJSONError("P-9", "expected ':'")
            self.pos += 1
            self.skip()
            result[name] = self.value(depth)
            self.skip()
            if self.pos >= self.end:
                raise StrictJSONError("P-9", "unterminated object")
            ch = self.text[self.pos]
            self.pos += 1
            if ch == "}":
                return result
            if ch != ",":
                raise StrictJSONError("P-9", "expected ',' or '}'")

    def array(self, depth: int) -> list[Any]:
        if depth > MAX_DEPTH:
            raise StrictJSONError("P-7", "nesting deeper than 64")
        self.pos += 1
        result: list[Any] = []
        self.skip()
        if self.pos < self.end and self.text[self.pos] == "]":
            self.pos += 1
            return result
        while True:
            self.skip()
            if len(result) >= MAX_ITEMS:
                raise StrictJSONError("P-8", "array has more than 10,000 elements")
            result.append(self.value(depth))
            self.skip()
            if self.pos >= self.end:
                raise StrictJSONError("P-9", "unterminated array")
            ch = self.text[self.pos]
            self.pos += 1
            if ch == "]":
                return result
            if ch != ",":
                raise StrictJSONError("P-9", "expected ',' or ']'")

    def string(self) -> str:
        text = self.text
        self.pos += 1  # opening quote
        parts: list[str] = []
        while True:
            match = _PLAIN.match(text, self.pos)
            assert match is not None
            if match.end() > self.pos:
                parts.append(match.group())
                self.pos = match.end()
            if self.pos >= self.end:
                raise StrictJSONError("P-9", "unterminated string")
            ch = text[self.pos]
            if ch == '"':
                self.pos += 1
                break
            if ch != "\\":
                raise StrictJSONError("P-9", "raw control character in a string")
            self.pos += 1
            if self.pos >= self.end:
                raise StrictJSONError("P-9", "unterminated escape")
            esc = text[self.pos]
            self.pos += 1
            if esc == "u":
                parts.append(self.unicode_escape())
            elif esc in _SIMPLE:
                parts.append(_SIMPLE[esc])
            else:
                raise StrictJSONError("P-9", "invalid escape")
        result = "".join(parts)
        if len(result) * 4 > MAX_STRING_BYTES and len(result.encode("utf-8")) > MAX_STRING_BYTES:
            raise StrictJSONError("P-8", "string longer than 1 MiB")
        return result

    def _hex4(self) -> int:
        match = _HEX4.match(self.text, self.pos)
        if match is None:
            raise StrictJSONError("P-9", "invalid \\u escape")
        self.pos = match.end()
        return int(match.group(), 16)

    def unicode_escape(self) -> str:
        code = self._hex4()
        if 0xDC00 <= code <= 0xDFFF:
            raise StrictJSONError("P-3", "lone low surrogate")
        if 0xD800 <= code <= 0xDBFF:
            if not self.text.startswith("\\u", self.pos):
                raise StrictJSONError("P-3", "lone high surrogate")
            self.pos += 2
            low = self._hex4()
            if not 0xDC00 <= low <= 0xDFFF:
                raise StrictJSONError("P-3", "high surrogate not followed by a low surrogate")
            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
        return chr(code)

    def number(self) -> int | float:
        match = _NUMBER.match(self.text, self.pos)
        if match is None:
            raise StrictJSONError("P-9", "malformed number")
        self.pos = match.end()
        literal = match.group()
        if match.group(1) is None and match.group(2) is None:
            # An integer literal. More than 17 characters cannot be within ±(2**53 − 1).
            if len(literal) > 17 or abs(int(literal)) > MAX_SAFE_INTEGER:
                raise StrictJSONError("P-6", "integer literal outside the safe range")
            return int(literal)
        value = float(literal)
        if value in (float("inf"), float("-inf")):
            raise StrictJSONError("P-6", "number overflows an IEEE-754 double")
        return value


def loads(data: bytes) -> Any:
    """Decode exactly one JSON value from *data* under the strict profile."""
    if data[:3] == b"\xef\xbb\xbf":
        raise StrictJSONError("P-2", "leading byte order mark")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StrictJSONError("P-1", "invalid UTF-8") from exc
    scanner = _Scanner(text)
    scanner.skip()
    if scanner.pos >= scanner.end:
        raise StrictJSONError("P-9", "no JSON value")
    value = scanner.value(0)
    scanner.skip()
    if scanner.pos != scanner.end:
        raise StrictJSONError("P-9", "data after the JSON value")
    return value
