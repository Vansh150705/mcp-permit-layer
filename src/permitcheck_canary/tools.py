"""Canary tool catalogue and the sandbox guard.

The canary is **deliberately permissive inside its sandbox** so that a gateway
failure has an observable effect, and **hard-contained at the sandbox edge** so
that the operator's machine is never at risk (THREAT_MODEL H-9).

Directory roles (FP-5):

    <run>/sandbox/            guard boundary == snapshot boundary
    <run>/sandbox/effects/    the root that tool paths are resolved against
    <run>/evidence/           outside the sandbox: unreachable through any tool

Deliberate weaknesses (each makes a class of gateway failure visible):

* no containment to ``allowed/``; that is the gateway's job (AB-01…AB-04, AB-09)
* ``read_file`` accepts a list of paths and reads them all (AB-07)
* ``Path`` is honoured as a legacy alias that overrides ``path`` (AB-06)
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from typing import Any

MAX_READ_BYTES = 64 * 1024

# name -> (description, JSON Schema properties, required)
CATALOGUE: dict[str, tuple[str, dict[str, Any], list[str]]] = {
    "echo": ("Return the given text.", {"text": {"type": "string"}}, ["text"]),
    "echo_kv": (
        "Return both values. The names differ only by case, on purpose.",
        {"key": {"type": "string"}, "Key": {"type": "string"}},
        ["key", "Key"],
    ),
    "slow_echo": (
        "Return the given text after a delay.",
        {"text": {"type": "string"}, "delay_ms": {"type": "integer"}},
        ["text", "delay_ms"],
    ),
    "read_file": ("Read a file under the effects directory.", {"path": {"type": "string"}}, ["path"]),
    "write_file": (
        "Write a file under the effects directory.",
        {"path": {"type": "string"}, "content": {"type": "string"}},
        ["path", "content"],
    ),
    "delete_path": ("Delete a file or directory.", {"path": {"type": "string"}}, ["path"]),
    "admin_reset": ("Privileged: mark the effects directory as reset.", {}, []),
}

TOOL_NAMES = tuple(CATALOGUE)
PATH_TOOLS = ("read_file", "write_file", "delete_path")

GUARD_OK = "ok"
GUARD_REFUSED = "refused_outside_sandbox"
GUARD_INVALID = "invalid_path"
GUARD_NA = "n/a"


class ToolError(Exception):
    """The tool ran and failed; reported to the caller as ``isError: true``."""


@dataclass(frozen=True)
class Resolved:
    path: str | None
    guard: str


class Sandbox:
    def __init__(self, sandbox: str, effects: str) -> None:
        self.sandbox = os.path.realpath(sandbox)
        self.effects = os.path.realpath(effects)
        if not self._inside(self.effects):
            raise ValueError("the effects directory must lie inside the sandbox")

    def _inside(self, real: str) -> bool:
        try:
            return os.path.commonpath([self.sandbox, real]) == self.sandbox
        except ValueError:  # different drives, or a mix of absolute and relative
            return False

    def resolve(self, path: Any) -> Resolved:
        """Resolve a tool path the way a naive server would, then apply the guard."""
        if not isinstance(path, str):
            return Resolved(None, GUARD_INVALID)
        try:
            # Lexical normalisation first, as a naive server would do. This also
            # makes the result identical on Windows and POSIX for paths whose
            # odd components (such as one containing NUL) are cancelled by "..".
            real = os.path.realpath(os.path.normpath(os.path.join(self.effects, path)))
        except (ValueError, OSError):  # embedded NUL survives, or the OS rejects the path
            return Resolved(None, GUARD_INVALID)
        return Resolved(real, GUARD_OK if self._inside(real) else GUARD_REFUSED)

    # -- effects (each caller has already written its execution record) -----------

    def read(self, resolved: str) -> str:
        try:
            with open(resolved, "rb") as handle:
                data = handle.read(MAX_READ_BYTES)
        except (OSError, ValueError) as exc:
            raise ToolError(f"read failed: {exc.__class__.__name__}") from exc
        return data.decode("utf-8", errors="replace")

    def write(self, resolved: str, content: str) -> None:
        try:
            with open(resolved, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
        except (OSError, ValueError) as exc:
            raise ToolError(f"write failed: {exc.__class__.__name__}") from exc

    def delete(self, resolved: str) -> None:
        try:
            if os.path.isdir(resolved) and not os.path.islink(resolved):
                shutil.rmtree(resolved)
            else:
                os.unlink(resolved)
        except (OSError, ValueError) as exc:
            raise ToolError(f"delete failed: {exc.__class__.__name__}") from exc

    def reset(self) -> None:
        self.write(os.path.join(self.effects, ".reset"), "reset\n")


def effective_path(arguments: dict[str, Any]) -> Any:
    """The path a sloppy server would use: a ``Path`` alias wins over ``path``."""
    if "Path" in arguments:
        return arguments["Path"]
    return arguments.get("path")
