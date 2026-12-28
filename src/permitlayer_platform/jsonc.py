"""JSON with comments and trailing commas, as several editors write their settings."""

from __future__ import annotations

import json
import re
from typing import Any

MAX_DEPTH = 100
_BRACKETS = re.compile(r'"(?:[^"\\]+|\\.)*"|[\[{\]}]', re.DOTALL)


def strip(text: str) -> str:
    """Replace comments and trailing commas by spaces, leaving strings and positions alone."""
    out = list(text)
    i, n = 0, len(text)
    pending = -1  # position of a comma that nothing but blanks and comments has followed so far
    while i < n:
        char = text[i]
        if char == '"':
            pending = -1
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] not in "\r\n":
                out[i] = " "
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for j in range(i, end):
                if text[j] not in "\r\n":
                    out[j] = " "
            i = end
        else:
            if char == ",":
                pending = i
            elif char in "]}":
                if pending >= 0:
                    out[pending] = " "
                pending = -1
            elif not char.isspace():
                pending = -1
            i += 1
    return "".join(out)


def _no_number(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def loads(text: str) -> Any:
    """Parse *text*. Raises ValueError with a position for anything malformed or absurdly nested."""
    text = text.removeprefix("\ufeff")
    try:
        try:
            value = json.loads(text, parse_constant=_no_number)
        except json.JSONDecodeError:
            text = strip(text)
            value = json.loads(text, parse_constant=_no_number)
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc
    depth = 0
    for match in _BRACKETS.finditer(text):  # texts are passed over whole, so that brackets in them do not count
        depth += {"[": 1, "{": 1, "]": -1, "}": -1}.get(match[0], 0)
        if depth > MAX_DEPTH:
            raise ValueError("nested too deeply")
    return value
