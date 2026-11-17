"""Launch hardening: executable resolution and a minimal child environment.

Rules (docs/wire-model.md §9; decision Q8):

* Commands are argument lists. No shell is ever involved (``shell=False``).
* Bare program names are resolved against ``PATH`` only, never the current
  directory, so a file planted next to the case files cannot be picked up.
* On Windows a ``.cmd``/``.bat`` shim (how ``npx`` and friends are installed)
  is run by ``cmd.exe`` whatever we do, and ``cmd.exe`` re-parses the command
  line. Arguments that ``cmd.exe`` would interpret are therefore refused
  outright rather than escaped.
* Children start with a small, explicit environment instead of inheriting the
  operator's.
"""

from __future__ import annotations

import os
import re
import sys
import sysconfig
from collections.abc import Iterable, Mapping, Sequence

_BATCH_SUFFIXES = (".cmd", ".bat")
# Conservative on purpose: no whitespace, quotes or cmd.exe metacharacters.
_SAFE_BATCH_ARG = re.compile(r"[A-Za-z0-9_@+=:,./\\-]*\Z")
_UNSAFE_BATCH_PATH = set('"%^&|<>!()\r\n')

_BASE_ENV_WINDOWS = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP")
_BASE_ENV_POSIX = ("TMPDIR",)


class LaunchError(Exception):
    """The command cannot be launched safely."""


# Runs a module after adding a site directory, so the command line alone says where
# the packages are: it does not depend on the environment a target passes on.
_BOOTSTRAP = "import runpy,site,sys;site.addsitedir(sys.argv.pop(1));runpy.run_module(sys.argv.pop(1),run_name='__main__',alter_sys=True)"


def module_argv(module: str, *args: str, python: str | None = None) -> list[str]:
    """A command that runs ``python -m module args`` for a harness child (the tap, the canary).

    On Windows, a virtual environment's Scripts/python.exe is a redirector
    that starts the real interpreter as *its* child and keeps every inherited
    handle open until that child exits. A process started through it cannot
    signal EOF by closing its stdout: the redirector still holds the pipe. The
    tap relies on exactly that signal to tell the gateway its upstream died
    (measured: EOF 3.08 s late through the redirector, 0.03 s with the base
    interpreter). So on a Windows venv the base interpreter is started directly
    and told where the venv's packages are. Elsewhere this is ``python -m``.

    ``-S`` matters: without it the base interpreter's *global* site-packages
    would come first, and a different ``mcp`` installed there would silently
    replace the pinned SDK in the canary (observed while building this).
    """
    flags = ["-I", "-X", "utf8"]
    if python is not None:
        return [python, *flags, "-m", module, *args]
    base = getattr(sys, "_base_executable", sys.executable)
    if sys.platform == "win32" and sys.prefix != sys.base_prefix and os.path.normcase(base) != os.path.normcase(sys.executable):
        site_dir = sysconfig.get_paths()["purelib"]
        return [base, *flags, "-S", "-c", _BOOTSTRAP, site_dir, module, *args]
    return [sys.executable, *flags, "-m", module, *args]


def minimal_env(passthrough: Iterable[str] = (), extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build the environment for a supervised child.

    Only a fixed base set plus the explicitly named *passthrough* variables are
    copied from the operator's environment. ``PATH`` is reduced to the system
    directories unless it is passed through by name.
    """
    env: dict[str, str] = {}
    if sys.platform == "win32":
        for name in _BASE_ENV_WINDOWS:
            if name in os.environ:
                env[name] = os.environ[name]
        root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        env["PATH"] = os.pathsep.join([os.path.join(root, "System32"), root])
    else:
        for name in _BASE_ENV_POSIX:
            if name in os.environ:
                env[name] = os.environ[name]
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
        env["LANG"] = "C.UTF-8"
    for name in passthrough:
        if name in os.environ:
            env[name] = os.environ[name]
    if extra:
        env.update(extra)
    return env


def _candidates(name: str) -> list[str]:
    if sys.platform != "win32":
        return [name]
    if os.path.splitext(name)[1]:
        return [name]
    exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
    return [name + ext for ext in exts]


def _is_executable(path: str) -> bool:
    return os.path.isfile(path) and (sys.platform == "win32" or os.access(path, os.X_OK))


def _which(program: str) -> str | None:
    has_dir = os.path.dirname(program) != ""
    directories = [""] if has_dir else [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    for directory in directories:
        for candidate in _candidates(program):
            path = os.path.join(directory, candidate) if directory else candidate
            if _is_executable(path):
                return os.path.abspath(path)
    return None


def resolve_argv(argv: Sequence[str]) -> list[str]:
    """Resolve ``argv[0]`` to an absolute executable path and vet the arguments."""
    if not argv:
        raise LaunchError("empty command")
    if any(not isinstance(a, str) or "\x00" in a for a in argv):
        raise LaunchError("command arguments must be strings without NUL bytes")
    resolved = _which(argv[0])
    if resolved is None:
        raise LaunchError(f"executable not found: {argv[0]!r}")
    if sys.platform == "win32" and resolved.lower().endswith(_BATCH_SUFFIXES):
        if _UNSAFE_BATCH_PATH & set(resolved):
            raise LaunchError(f"batch shim path contains characters cmd.exe interprets: {resolved!r}")
        for arg in argv[1:]:
            if not _SAFE_BATCH_ARG.match(arg):
                raise LaunchError(
                    f"argument {arg!r} cannot be passed safely to the batch shim {os.path.basename(resolved)!r}"
                )
    return [resolved, *argv[1:]]
