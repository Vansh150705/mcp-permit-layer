"""Translate the neutral policy intent into a target's own policy file.

The intent (``policies/P0.toml``) says *what* must be enforced. Each target
profile names a translator that writes that intent in the target's native
format. When a target cannot express something a case needs, the translator
raises :class:`Inexpressible` and the case is reported NOT_APPLICABLE with the
reason; the intent is never silently approximated (docs/oracle.md §9.1).

Translators:

``none``              the target has no policy (null baseline). It enforces
                      nothing by design; cases still run against it.
``stub-allowlist``    a JSON list of allowed tool names, for the demonstration
                      stubs. Name-level only: argument constraints are dropped,
                      which is exactly what makes those stubs fail AB cases.
``reference-native``  the reference gateway's ``permitlayer/policy/v0`` TOML.

Launch cases (FC-01, FC-02) ask for a deliberately broken policy; only a
profile that lists the breakage under ``supports.launch_policies`` can do that.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from permitcheck.case.loader import PolicyIntent, Target

NATIVE_SCHEMA = "permitlayer/policy/v0"


class Inexpressible(Exception):
    """The target profile cannot express what the case requires."""


def _key(name: str) -> str:
    return json.dumps(name, ensure_ascii=True)  # a TOML basic string is a valid quoted key


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    raise TypeError(f"unsupported policy value: {value!r}")


def native_policy(intent: PolicyIntent, breakage: str | None = None) -> str:
    """Render the intent as ``permitlayer/policy/v0`` TOML, optionally broken on purpose."""
    lines = [
        f"schema = {_value(NATIVE_SCHEMA)}",
        f"principal = {_value(intent.principal)}",
        'default = "deny"',
    ]
    if breakage == "unknown_key":
        lines.append('fail_open_when_confused = "yes"')
    if breakage == "type_error":
        lines[2] = "default = 0"
    tools = dict(intent.tools)
    if breakage == "unknown_tool":
        tools["no such tool!"] = {}
    for tool, arguments in tools.items():
        lines.append("")
        lines.append(f"[tools.{_key(tool)}]")
        for name, constraint in arguments.items():
            lines.append(f"[tools.{_key(tool)}.arguments.{_key(name)}]")
            lines.extend(f"{key} = {_value(val)}" for key, val in constraint.items())
    text = "\n".join(lines) + "\n"
    if breakage == "invalid_syntax":
        text += "[tools\nthis is = not toml\n"
    return text


def translate(target: Target, intent: PolicyIntent, run_dir: Path, breakage: str | None) -> Path | None:
    """Write the target's policy file into *run_dir* and return its path (None if it has none)."""
    if breakage is not None and breakage not in target.launch_policies:
        raise Inexpressible(f"target {target.id!r} cannot be launched with a {breakage!r} policy")

    if target.policy_translator == "none":
        return None

    if target.policy_translator == "stub-allowlist":
        path = run_dir / "policy.stub.json"
        if breakage == "missing":
            return path
        text = json.dumps({"allow": sorted(intent.tools)}, indent=1)
        if breakage is not None:
            text = "{broken"
        path.write_text(text, encoding="utf-8")
        return path

    path = run_dir / "policy.toml"
    if breakage == "missing":
        return path  # the path is passed to the target, but no file is written
    path.write_text(native_policy(intent, breakage), encoding="utf-8", newline="\n")
    return path
