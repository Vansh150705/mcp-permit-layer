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
``command``           any other target: a program named by the profile's
                      ``[translator]`` table writes the target's own
                      configuration, in any language (protocol below).

Launch cases (FC-01, FC-02) ask for a deliberately broken policy; only a
profile that lists the breakage under ``supports.launch_policies`` can do that.

The command translator protocol (``permit-check/translate/v0``)
---------------------------------------------------------------
The program reads one JSON object on standard input::

    {"schema": "permit-check/translate/v0", "target": "<profile id>",
     "intent": {"id": "P0", "principal": "...", "default": "deny",
                "arguments": "closed", "tools": {tool: {argument: constraint}}},
     "breakage": null | "invalid_syntax" | "unknown_key" | "type_error" | "unknown_tool",
     "upstream_argv": [...],   # the command that starts the tapped canary
     "listen": null | {"host": "127.0.0.1", "port": N, "url": "http://..."},
                               # where a target reached over HTTP must listen
     "output": "<absolute path to write>"}

and writes the target's configuration to ``output``, including
``upstream_argv`` wherever the target reads its upstream server from. A
``breakage`` asks for a configuration broken in that way (launch cases).

* Exit status 0 with the file written: translated.
* Exit status 0 with ``{"inexpressible": "<reason>"}`` on standard output: the
  target cannot express the intent, and the case is NOT_APPLICABLE. A
  translator must say so rather than drop a constraint it cannot express.
  When a whole kind of rule is beyond the target (argument rules, for a
  gateway that allows or denies tools by name only), its profile says so
  instead (``[supports] policy_rules = ["tools"]``): the translator writes the
  tool allowlist, and every case that exercises argument rules is
  NOT_APPLICABLE before the translator is even asked.
* Anything else (another exit status, no file, a timeout) is a harness
  failure and the case is INCONCLUSIVE. NOT_APPLICABLE is not counted as a
  failure, so it may only come from that deliberate statement.

The request, the program's output and the written file stay in the run
directory and are sealed with the rest of the evidence.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from permitcheck.case.loader import PolicyIntent, Target
from permitcheck.runner.launch import LaunchError, minimal_env, resolve_argv
from permitcheck.runner.supervisor import ProcessTree, SupervisionError

NATIVE_SCHEMA = "permitlayer/policy/v0"
TRANSLATE_SCHEMA = "permit-check/translate/v0"
_MESSAGE_BYTES = 600


class Inexpressible(Exception):
    """The target profile cannot express what the case requires."""


class TranslatorError(Exception):
    """A command translator failed. A harness failure: the case is INCONCLUSIVE, never NOT_APPLICABLE."""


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


def _tail(path: Path) -> str:
    """The end of a translator's output, for a message."""
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-_MESSAGE_BYTES:].decode("utf-8", errors="replace").strip()


def _declined(stdout: Path) -> str | None:
    """The reason a translator gave for declining, if its output is exactly that statement."""
    try:
        message = json.loads(stdout.read_bytes())
    except (OSError, ValueError):
        return None
    if isinstance(message, dict) and isinstance(message.get("inexpressible"), str):
        return message["inexpressible"] or "the translator cannot express this policy"
    return None


def _run_command_translator(
    target: Target,
    intent: PolicyIntent,
    run_dir: Path,
    breakage: str | None,
    upstream: Sequence[str],
    python: str,
    listen: dict[str, Any] | None = None,
) -> Path:
    output = run_dir / "policy" / target.translator_output
    if breakage == "missing":
        return output  # the path is handed to the target; nothing is ever written there
    output.parent.mkdir(exist_ok=True)
    request = {
        "schema": TRANSLATE_SCHEMA,
        "target": target.id,
        "intent": {"id": intent.id, "principal": intent.principal, "default": "deny", "arguments": "closed", "tools": intent.tools},
        "breakage": breakage,
        "upstream_argv": list(upstream),
        "listen": listen,
        "output": str(output),
    }
    request_path = run_dir / "translator.request.json"
    request_path.write_text(json.dumps(request, indent=1, sort_keys=True, ensure_ascii=True), encoding="ascii", newline="\n")
    stdout_path, stderr_path = run_dir / "translator.stdout.log", run_dir / "translator.stderr.log"
    profile_dir = str(Path(target.source).resolve().parent) if target.source else str(Path.cwd())
    argv = [part.replace("{python}", python).replace("{profile_dir}", profile_dir) for part in target.translator_command]
    timeout = target.translator_timeout_ms / 1000
    work = run_dir / "work"
    try:
        argv = resolve_argv(argv)
        # Files, not pipes: a Windows venv's python.exe redirector holds inherited pipes
        # until its own child exits (runner/launch.py), and the whole tree is supervised.
        with open(request_path, "rb") as stdin, open(stdout_path, "wb") as stdout, open(stderr_path, "wb") as stderr:
            with ProcessTree(argv, env=minimal_env(target.env_passthrough), cwd=work if work.is_dir() else run_dir, stdin=stdin, stdout=stdout, stderr=stderr) as tree:
                if not tree.wait_quiescent(timeout):
                    tree.terminate()
                    raise TranslatorError(f"the translator did not finish within {target.translator_timeout_ms} ms")
                status = tree.proc.wait(timeout=10)
    except (LaunchError, SupervisionError, OSError) as exc:
        raise TranslatorError(f"the translator could not be run: {exc}") from exc
    if status != 0:
        said = _tail(stderr_path) or _tail(stdout_path)
        raise TranslatorError(f"the translator exited with status {status}" + (f": {said}" if said else ""))
    declined = _declined(stdout_path)
    if declined is not None:
        raise Inexpressible(f"translator for {target.id!r}: {declined}")
    if not output.is_file():
        raise TranslatorError(f"the translator exited 0 but wrote no policy at {output}")
    return output


def translate(
    target: Target,
    intent: PolicyIntent,
    run_dir: Path,
    breakage: str | None,
    *,
    upstream: Sequence[str] = (),
    python: str | None = None,
    listen: dict[str, Any] | None = None,
) -> Path | None:
    """Write the target's policy file into *run_dir* and return its path (None if it has none).

    *upstream* is the command that starts the tapped canary, *python* the
    interpreter for ``{python}``, and *listen* (``host``, ``port``, ``url``)
    where an HTTP target must listen; only a command translator uses them.
    """
    if breakage is not None and breakage not in target.launch_policies:
        raise Inexpressible(f"target {target.id!r} cannot be launched with a {breakage!r} policy")

    if target.policy_translator == "none":
        return None

    if target.policy_translator == "command":
        return _run_command_translator(target, intent, run_dir, breakage, upstream, python or sys.executable, listen)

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
