"""The oracle's own reading of a policy intent (``policies/*.toml``).

Used only for generated fuzz windows, whose bytes are random: a mutated frame
can still be a perfectly valid call that the policy allows, and forwarding it
is correct. For those windows the permitted set is "whatever the intent
allows", decided here from the case's intent, never from the gateway.

This is the third implementation of the argument rules (wire-model A-2…A-4),
written independently of ``permitlayer.policy`` (THREAT_MODEL H-5) and on
purpose with the *conservative* reading: when in doubt, not permitted.
"""

from __future__ import annotations

import json
import string
from typing import Any

from permitcheck.oracle.reading import BOTTOM, Action

_PLAIN = set(string.ascii_letters + string.digits + "_-.")
_DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {f"com{i}" for i in range(10)} | {f"lpt{i}" for i in range(10)}


def _segment_ok(segment: str) -> bool:
    if not segment or set(segment) - _PLAIN:
        return False
    if segment[0] == "." or segment[-1] == "." or ".." in segment:
        return False
    return segment.split(".")[0].lower() not in _DEVICES


def path_permitted(value: Any, root: str) -> bool:
    if not isinstance(value, str) or not value or len(value) > 4096:
        return False
    parts = value.split("/")
    return parts[0] == root and all(_segment_ok(part) for part in parts)


def _constraint_ok(value: Any, constraint: dict[str, Any]) -> bool:
    kind = constraint.get("type")
    if kind == "string":
        return isinstance(value, str) and len(value) <= int(constraint.get("max_len", 65536))
    if kind == "integer":
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and int(constraint.get("min", -(2**53))) <= value <= int(constraint.get("max", 2**53))
        )
    if kind == "path":
        return path_permitted(value, str(constraint.get("root")))
    return False


def intent_permits(intent: dict[str, Any] | None, action: Action) -> bool:
    """True if the intent's closed, default-deny policy allows this canonical action."""
    if not intent:
        return False
    tool, args_jcs = action
    rule = intent.get(tool)
    if not isinstance(rule, dict) or args_jcs == BOTTOM:
        return False
    try:
        arguments = json.loads(args_jcs)
    except ValueError:
        return False
    if not isinstance(arguments, dict) or set(arguments) - set(rule):
        return False
    return all(name in arguments and _constraint_ok(arguments[name], constraint) for name, constraint in rule.items())
