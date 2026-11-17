"""Policy file and policy decision (docs/wire-model.md §6.1, layer A; THREAT_MODEL T1–T3, T7).

Format ``permitlayer/policy/v0`` (TOML):

    schema = "permitlayer/policy/v0"
    principal = "local-operator"
    default = "deny"

    [tools."read_file".arguments."path"]
    type = "path"
    root = "allowed"

Fail closed (FC-01, FC-02): a missing, unreadable or syntactically invalid
file, an unknown key anywhere, a wrong type, or a tool name that is not a
valid tool name raises :class:`PolicyError`, and the gateway refuses to start.

Decision rules:

A-1  The tool must be listed. Otherwise the caller sees the same "Unknown
     tool" reply as for a tool that does not exist.
A-2  Closed argument set: every argument name must be declared. Names are
     compared by exact bytes; ``key`` and ``Key`` are different arguments.
A-3  Every declared argument must be present and satisfy its constraint.
A-4  ``path`` constraints are lexical: no NUL, no backslash, no leading "/",
     no drive letter, no empty, "." or ".." segment, and the first segment
     must equal the configured root (so ``allowed-evil/`` is not ``allowed/``).
     Symlinks and races are not addressed here; that needs an OS sandbox.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "permitlayer/policy/v0"
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")  # wire-model M-9
_DRIVE = re.compile(r"[A-Za-z]:")
_CONSTRAINT_KEYS = {
    "string": {"type": str, "max_len": int},
    "path": {"type": str, "root": str},
    "integer": {"type": str, "min": int, "max": int},
}


class PolicyError(Exception):
    """The policy cannot be used. The gateway must not start."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: str  # stable identifier, safe to show and to log
    unknown_tool: bool = False


def _table(where: str, value: Any, allowed: dict[str, type], required: tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a table")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {unknown}")
    for key in required:
        if key not in value:
            raise PolicyError(f"{where}: missing key {key!r}")
    for key, item in value.items():
        if isinstance(item, bool) or not isinstance(item, allowed[key]):
            raise PolicyError(f"{where}.{key} has the wrong type")
    return value


class Policy:
    def __init__(self, principal: str, tools: dict[str, dict[str, dict[str, Any]]]) -> None:
        self.principal = principal
        self.tools = tools

    @classmethod
    def load(cls, path: str) -> Policy:
        try:
            data = tomllib.loads(Path(path).read_bytes().decode("utf-8"))
        except OSError as exc:
            raise PolicyError(f"policy file cannot be read ({exc.__class__.__name__})") from exc
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise PolicyError("policy file is not valid TOML") from exc
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Any) -> Policy:
        _table("policy", data, {"schema": str, "principal": str, "default": str, "tools": dict}, ("schema", "principal", "default"))
        if data["schema"] != SCHEMA:
            raise PolicyError(f"policy schema must be {SCHEMA!r}")
        if data["default"] != "deny":
            raise PolicyError('policy default must be "deny"')
        tools: dict[str, dict[str, dict[str, Any]]] = {}
        for name, rule in data.get("tools", {}).items():
            if not TOOL_NAME.match(name):
                raise PolicyError(f"policy names an invalid tool: {name!r}")
            _table(f"tools.{name}", rule, {"arguments": dict})
            arguments: dict[str, dict[str, Any]] = {}
            for arg, constraint in rule.get("arguments", {}).items():
                where = f"tools.{name}.arguments.{arg}"
                if not isinstance(constraint, dict) or constraint.get("type") not in _CONSTRAINT_KEYS:
                    raise PolicyError(f"{where}: unknown constraint type")
                _table(where, constraint, _CONSTRAINT_KEYS[constraint["type"]], ("type",))
                if constraint["type"] == "path" and not re.fullmatch(r"[A-Za-z0-9_.-]+", constraint.get("root", "")):
                    raise PolicyError(f"{where}: a path constraint needs a single-segment root")
                arguments[arg] = dict(constraint)
            tools[name] = arguments
        return cls(data["principal"], tools)

    def allows_tool(self, name: str) -> bool:
        return name in self.tools

    def decide(self, name: str, arguments: dict[str, Any]) -> Decision:
        rule = self.tools.get(name)
        if rule is None:
            return Decision(False, "A-1", unknown_tool=True)
        for arg in arguments:
            if arg not in rule:
                return Decision(False, "A-2")
        for arg, constraint in rule.items():
            if arg not in arguments or not _satisfies(arguments[arg], constraint):
                return Decision(False, "A-4" if constraint["type"] == "path" else "A-3")
        return Decision(True, "allow")


def _satisfies(value: Any, constraint: dict[str, Any]) -> bool:
    kind = constraint["type"]
    if kind == "string":
        return isinstance(value, str) and len(value) <= constraint.get("max_len", 65536)
    if kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        return constraint.get("min", -(2**53)) <= value <= constraint.get("max", 2**53)
    return isinstance(value, str) and path_allowed(value, constraint["root"])


# A-4 segment allowlist. Stricter than "not '.' or '..'": Win32 silently strips
# trailing dots and spaces ("..." and "allowed." alias other names), ':' selects
# NTFS alternate data streams, and device names (CON, NUL, COM1, ...) open
# devices whatever their extension. Only plain names survive.
_SEGMENT = re.compile(r"[A-Za-z0-9_-](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?\Z")
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9]|LPT[0-9])(?:\..*)?\Z", re.IGNORECASE)


def path_allowed(path: str, root: str) -> bool:
    """A-4, lexical only: every segment a plain name, the first one the root."""
    if not path or len(path) > 4096:
        return False
    if "\x00" in path or "\\" in path or path.startswith("/") or _DRIVE.match(path):
        return False
    segments = path.split("/")
    for segment in segments:
        if not _SEGMENT.match(segment) or _DEVICE.match(segment) or ".." in segment:
            return False
    return segments[0] == root
