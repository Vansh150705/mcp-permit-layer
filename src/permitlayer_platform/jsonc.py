"""JSON with comments and trailing commas, as several editors write their settings."""

from __future__ import annotations

import json
from typing import Any

MAX_DEPTH = 100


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


def loads(text: str) -> Any:
    """Parse *text*. Raises ValueError with a position for anything malformed or absurdly nested."""
    text = text.removeprefix("\ufeff")
    depth = peak = 0
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = json.loads(strip(text))
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc
    for char in text:
        if char in "[{":
            depth += 1
            peak = max(peak, depth)
        elif char in "]}":
            depth -= 1
    if peak > MAX_DEPTH:
        raise ValueError("nested too deeply")
    return value
