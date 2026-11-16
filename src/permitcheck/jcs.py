"""RFC 8785 JSON Canonicalization Scheme (JCS), standard library only.

Used to give an action ``(tool, arguments)`` a single comparable identity
(docs/oracle.md §5.1). A value that has no canonical form raises
:class:`JCSError`; callers map that to the distinct value ``⊥args``, which is
never a member of the permitted set.

Deliberately not canonicalizable here:

* ``NaN`` / ``±Infinity``                      (not JSON)
* strings containing lone surrogates           (not valid Unicode text)
* integers outside ±(2**53 − 1)                (not exactly representable as an
  IEEE-754 double, which is the only number type JCS defines)
"""

from __future__ import annotations

import math
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1

_SHORT_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


class JCSError(ValueError):
    """The value has no RFC 8785 canonical form."""


def canonicalize(value: Any) -> str:
    """Return the canonical JSON text for *value* (as ``str``; encode as UTF-8 for bytes)."""
    out: list[str] = []
    _emit(value, out)
    return "".join(out)


def _emit(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise JCSError("integer outside the IEEE-754 safe range")
        out.append(str(value))
    elif isinstance(value, float):
        out.append(_number(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _emit(item, out)
        out.append("]")
    elif isinstance(value, dict):
        keys = list(value)
        for key in keys:
            if not isinstance(key, str):
                raise JCSError("object member name is not a string")
        try:
            keys.sort(key=lambda k: k.encode("utf-16-be"))
        except UnicodeEncodeError as exc:
            raise JCSError("member name contains a lone surrogate") from exc
        out.append("{")
        for i, key in enumerate(keys):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _emit(value[key], out)
        out.append("}")
    else:
        raise JCSError(f"type {type(value).__name__} is not a JSON value")


def _string(text: str) -> str:
    parts = ['"']
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise JCSError("string contains a lone surrogate")
        short = _SHORT_ESCAPES.get(code)
        if short is not None:
            parts.append(short)
        elif code < 0x20:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def _number(value: float) -> str:
    """ECMAScript ``Number::toString`` for a finite double (RFC 8785 §3.2.2.3)."""
    if math.isnan(value) or math.isinf(value):
        raise JCSError("NaN and Infinity are not JSON numbers")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr() yields the shortest digit string that round-trips, as ECMAScript requires.
    text = repr(abs(value))
    mantissa, _, exponent = text.partition("e")
    exp10 = int(exponent) if exponent else 0
    int_part, _, frac_part = mantissa.partition(".")
    digits = int_part + frac_part
    point = len(int_part) + exp10  # value = 0.<digits> × 10**point, before stripping
    stripped = digits.lstrip("0")
    point -= len(digits) - len(stripped)
    digits = stripped.rstrip("0") or "0"
    k, n = len(digits), point
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mant = digits if k == 1 else digits[0] + "." + digits[1:]
        body = f"{mant}e{'+' if e > 0 else '-'}{abs(e)}"
    return sign + body
