"""RFC 8785 canonical JSON for the gateway (audit digests, outgoing serialization).

Written separately from ``permitcheck.jcs`` on purpose (THREAT_MODEL H-5), and
differently: numbers are formatted by searching for the shortest precision
that round-trips rather than by reading ``repr``. tests/independence checks
that both produce the same bytes.
"""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Any

_SAFE = 2**53 - 1
_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


class CanonicalizationError(ValueError):
    pass


def _quote(text: str) -> str:
    out = ['"']
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalizationError("lone surrogate")
        if code in _ESCAPES:
            out.append(_ESCAPES[code])
        elif code < 0x20:
            out.append("\\u%04x" % code)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _shortest_digits(value: float) -> tuple[str, int]:
    """(digits, exponent) with value == 0.<digits> × 10**exponent, digits minimal (ECMAScript Number::toString).

    At each length k, the correctly rounded k-digit string is not always the
    only candidate: when the exact value lies halfway, half-even rounding may
    pick a neighbour that does not round-trip while the other one does (found
    by the differential test against the oracle: 2**-24). So both neighbours
    are tried, and among those that round-trip the one closest to the exact
    value wins, ties going to the even digit string.
    """
    exact = Decimal(value)
    for precision in range(17):
        mantissa, exponent = format(value, f".{precision}e").split("e")
        sign_free = mantissa.replace(".", "")
        base = int(sign_free)
        scale = int(exponent) - precision
        candidates = []
        for digits in (base - 1, base, base + 1):
            if digits <= 0 or len(str(digits)) != precision + 1:
                continue
            if float(f"{digits}e{scale}") == value:
                candidates.append((abs(Decimal(digits).scaleb(scale) - exact), digits % 2, digits))
        if candidates:
            digits = min(candidates)[2]
            text = str(digits).rstrip("0") or "0"
            return text, scale + precision + 1
    raise CanonicalizationError("number does not round-trip")  # unreachable for finite doubles


def _number(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        raise CanonicalizationError("not a finite number")
    if value == 0:
        return "0"
    sign, value = ("-", -value) if value < 0 else ("", value)
    digits, n = _shortest_digits(value)
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * -n + digits
    exponent = n - 1
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{sign}{mantissa}e{'+' if exponent > 0 else '-'}{abs(exponent)}"


def dumps(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, int):
        if abs(value) > _SAFE:
            raise CanonicalizationError("integer outside the safe range")
        return str(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, list):
        return "[" + ",".join(dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        try:
            names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        except (AttributeError, UnicodeEncodeError) as exc:
            raise CanonicalizationError("invalid member name") from exc
        return "{" + ",".join(_quote(name) + ":" + dumps(value[name]) for name in names) + "}"
    raise CanonicalizationError(f"not a JSON value: {type(value).__name__}")
