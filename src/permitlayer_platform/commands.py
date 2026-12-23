"""What a launch command really starts.

``npx -y @scope/server@1.2.3 /data`` starts an npm package, ``cmd /c npx …``
starts the same one, ``npx mcp-remote https://…`` is a bridge to a remote
server. The answer gives a server its identity across clients, says whether its
version is fixed, and where its source may be. Nothing here runs or reads
anything: a command is only a list of strings.
"""

from __future__ import annotations

import posixpath
import re
import shlex
import urllib.parse
from dataclasses import dataclass, field, replace
from typing import Iterable

EXACT_NPM = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
EXACT_PYPI = re.compile(r"\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[0-9A-Za-z.]+)?\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SHELL_META = re.compile(r"[|&;<>`\n]|\$\(")
_SHELLS = ("sh", "bash", "zsh", "dash", "fish", "ksh")
_BRIDGES = ("mcp-remote", "mcp-proxy", "supergateway", "mcp-remote-client", "@geelen/mcp-remote")
_SCRIPT = re.compile(r"\.(?:py|pyw|js|mjs|cjs|ts|mts|cts|tsx|jar|dll|rb|php|sh|ps1|bat|cmd)(?::[A-Za-z_][\w.]*)?\Z", re.IGNORECASE)

_NPM_VALUES = ("-p", "--package", "-c", "--call", "--registry", "-w", "--workspace", "--prefix", "--cache", "--userconfig")
_UV_VALUES = (
    "--from", "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index", "--index-url", "-i", "--extra-index-url", "--default-index",
    "--find-links", "-f", "--directory", "--project", "--env-file", "--extra", "--group", "--prerelease", "--resolution", "--exclude-newer", "--cache-dir",
    "--link-mode", "--index-strategy", "--config-file", "-C", "--constraints", "-c", "-m", "--module",
)  # fmt: skip
_DOCKER_VALUES = (
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "--network", "--net", "-p", "--publish", "-u", "--user", "-w", "--workdir",
    "--entrypoint", "-m", "--memory", "--memory-swap", "--cpus", "--cap-add", "--cap-drop", "--security-opt", "--pid", "--ipc", "--uts", "--userns", "-l",
    "--label", "--platform", "--pull", "--add-host", "--device", "--gpus", "--tmpfs", "--ulimit", "--restart", "-h", "--hostname", "--dns", "--log-driver",
    "--log-opt", "--shm-size", "--stop-timeout", "--pids-limit", "--runtime", "--cgroupns", "--volumes-from", "--expose", "--ip", "--group-add", "--sysctl",
)  # fmt: skip
_PYTHON_VALUES = ("-X", "-W", "--check-hash-based-pycs")
_NODE_VALUES = ("-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--env-file", "--title", "--max-old-space-size")


@dataclass(frozen=True)
class Launch:
    runner: str  # "npx", "uvx", "docker", "python", "node", "binary", "shell", "url", …
    identity: str  # "npm:@scope/server", "pypi:name", "oci:repo/image", "path:/abs/server.py", "url:https://…", "command:name"
    ecosystem: str | None = None  # "npm", "pypi", "oci"
    package: str | None = None
    version: str | None = None  # as written
    pinned: bool | None = None  # None: there is no version to pin
    origin: str = "registry"  # or "git", "url", "local"
    path: str | None = None  # a local script or directory
    url: str | None = None  # the remote server, also behind a bridge
    shell_text: str | None = None  # the text a shell interprets, if one does
    container: tuple[tuple[str, str], ...] = ()  # container options as (name, value)
    extras: tuple[str, ...] = field(default=())  # further packages installed for it, as written
    rest: tuple[str, ...] = ()  # what the server itself receives


def executable(command: str) -> str:
    """The bare name of a program: no directory, no Windows suffix, lower case."""
    name = re.split(r"[\\/]", command.strip().strip('"'))[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1|com)\Z", "", name)


def split_options(args: Iterable[str], with_value: tuple[str, ...]) -> tuple[list[tuple[str, str]], list[str]]:
    """Options up to the first positional argument, and everything from there on."""
    args = list(args)
    options: list[tuple[str, str]] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            i += 1
            break
        if not arg.startswith("-") or arg == "-":
            break
        if arg.startswith("--") and "=" in arg:
            name, value = arg.split("=", 1)
            options.append((name, value))
        elif arg in with_value and i + 1 < len(args):
            i += 1
            options.append((arg, args[i]))
        else:
            options.append((arg, ""))
        i += 1
    return options, args[i:]


def normal_url(url: str) -> str:
    """A URL as an identity: no credentials, query, fragment or default port; lower-case host."""
    parts = urllib.parse.urlsplit(url.strip())
    host = (parts.hostname or "").rstrip(".").lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    default = {"https": 443, "http": 80}.get(parts.scheme.lower())
    return f"{parts.scheme.lower()}://{host}{'' if port in (None, default) else f':{port}'}{parts.path.rstrip('/')}"


def normal_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_npm(spec: str) -> Launch:
    """An npm package specifier: ``name``, ``@scope/name@range``, a git or tarball address, a local path."""
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"[A-Za-z]:[\\/]", spec):
        path = spec.removeprefix("file:")
        return Launch("npx", f"path:{path}", "npm", None, None, None, "local", path)
    if re.match(r"(?:git\+|git:|git@|github:|gitlab:|bitbucket:)", spec) or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.+)?", spec):
        address, _, reference = spec.partition("#")
        return Launch("npx", f"git:{address}", "npm", address, reference or None, bool(COMMIT.match(reference)), "git")
    if spec.startswith(("http://", "https://")):
        return Launch("npx", f"tarball:{normal_url(spec)}", "npm", normal_url(spec), None, False, "url")
    at = spec.find("@", 1)
    name, version = (spec, None) if at < 0 else (spec[:at], spec[at + 1 :] or None)
    return Launch("npx", f"npm:{name.lower()}", "npm", name, version, bool(version and EXACT_NPM.match(version)))


def parse_pypi(spec: str) -> Launch:
    """A PyPI requirement as uv and pipx accept it: ``name``, ``name==1``, ``name@1``, a git or file address."""
    spec = spec.strip()
    named = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*@\s*(git\+.+|https?://.+)\Z", spec)
    address = named.group(2) if named else spec
    if address.startswith("git+"):
        base, _, reference = address.rpartition("@") if "@" in address.split("://", 1)[-1] else (address, "", "")
        return Launch("uvx", f"git:{base or address}", "pypi", named.group(1) if named else (base or address), reference or None, bool(COMMIT.match(reference)), "git")
    if address.startswith(("http://", "https://")):
        return Launch("uvx", f"tarball:{normal_url(address)}", "pypi", named.group(1) if named else normal_url(address), None, False, "url")
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"[A-Za-z]:[\\/]", spec) or spec.endswith((".whl", ".tar.gz")):
        path = spec.removeprefix("file://")
        return Launch("uvx", f"path:{path}", "pypi", None, None, None, "local", path)
    match = re.match(r"([A-Za-z0-9][\w.-]*?)(?:\[[^\]]*\])?\s*(?:(===?|[<>~!]=?|@)\s*(.+))?\Z", spec)
    if not match:
        return Launch("uvx", f"command:{spec}", "pypi", None, None, None)
    name, operator, version = normal_pypi(match.group(1)), match.group(2), match.group(3)
    pinned = operator in ("==", "===", "@") and bool(EXACT_PYPI.match(version or ""))
    shown = version if operator in ("==", "===", "@", None) else f"{operator}{version}"
    return Launch("uvx", f"pypi:{name}", "pypi", name, shown, pinned)


def parse_image(image: str) -> Launch:
    """A container image reference; only a digest pins it, because a tag can be moved."""
    name, _, digest = image.partition("@")
    slash = name.rfind("/")
    colon = name.find(":", slash + 1)
    repository, tag = (name, None) if colon < 0 else (name[:colon], name[colon + 1 :])
    return Launch("docker", f"oci:{repository.lower()}", "oci", repository, digest or tag, digest.startswith("sha256:"))


def _absolute(path: str, cwd: str | None) -> str:
    path = re.sub(r"(\.(?:py|js|ts|mjs|cjs)):[A-Za-z_][\w.]*\Z", r"\1", path)  # "server.py:app"
    if re.match(r"[A-Za-z]:[\\/]|[\\/]|~", path) or not cwd:
        return path
    joiner = "\\" if "\\" in cwd or re.match(r"[A-Za-z]:", cwd) else "/"
    return posixpath.join(cwd, path) if joiner == "/" else cwd.rstrip("\\/") + "\\" + path.removeprefix(".\\").removeprefix("./")


def _local(runner: str, path: str, cwd: str | None, rest: list[str]) -> Launch:
    path = _absolute(path, cwd)
    return Launch(runner, f"path:{path}", path=path, origin="local", rest=tuple(rest))


def analyse(command: str, args: Iterable[str], cwd: str | None = None, *, _depth: int = 0) -> Launch:
    """Work out what *command* starts. Never fails: an unknown program is a ``command:``."""
    args = [str(a) for a in args]
    name = executable(command)
    fallback = Launch("binary", f"command:{name}", rest=tuple(args))
    if re.search(r"[\\/]", command) and name not in (*_SHELLS, "cmd", "powershell", "pwsh", "npx", "uvx", "uv", "docker", "podman", "python", "python3", "node"):
        path = _absolute(command, cwd)
        fallback = Launch("binary", f"path:{path}", path=path, origin="local", rest=tuple(args))
    if _depth > 4:
        return fallback

    def inner(rest: list[str], directory: str | None = None) -> Launch:
        return analyse(rest[0], rest[1:], directory or cwd, _depth=_depth + 1) if rest else fallback

    def shell(text: str) -> Launch:
        if SHELL_META.search(text):
            return replace(fallback, runner="shell", shell_text=text)
        try:
            words = shlex.split(text, posix=True)
        except ValueError:
            return replace(fallback, runner="shell", shell_text=text)
        return replace(inner(words), shell_text=text)

    if name in ("cmd",):
        flags = [a for a in args if a.startswith("/")]
        rest = args[len(flags) :]
        if not any(f.lower() in ("/c", "/k") for f in flags):
            return fallback
        joined = " ".join(rest)
        return replace(fallback, runner="shell", shell_text=joined) if SHELL_META.search(joined) else inner(shlex.split(joined, posix=False) if len(rest) == 1 else rest)
    if name in ("powershell", "pwsh"):
        for i, arg in enumerate(args):
            if arg.lower() in ("-command", "-c") and i + 1 < len(args):
                return shell(" ".join(args[i + 1 :]))
            if arg.lower() in ("-file", "-f") and i + 1 < len(args):
                return _local("shell", args[i + 1], cwd, args[i + 2 :])
            if arg.lower() in ("-encodedcommand", "-enc", "-e", "-ec"):
                return replace(fallback, runner="shell", shell_text=" ".join(args))
        return fallback
    if name in _SHELLS:
        options, rest = split_options(args, ("-o",))
        if any(o.startswith("-") and not o.startswith("--") and "c" in o for o, _ in options) and rest:
            return shell(rest[0])
        return _local("shell", rest[0], cwd, rest[1:]) if rest else fallback
    if name in ("env", "sudo", "nohup", "nice", "time", "command", "exec"):
        rest = list(args)
        while rest and (rest[0].startswith("-") or re.match(r"[A-Za-z_]\w*=", rest[0])):
            rest.pop(0)
        return inner(rest)

    if name in ("npx", "bunx", "pnpx") or (name, *args[:1]) in (("npm", "exec"), ("npm", "x"), ("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"), ("bun", "x")):
        options, rest = split_options(args if name in ("npx", "bunx", "pnpx") else args[1:], _NPM_VALUES)
        packages = [v for o, v in options if o in ("-p", "--package") and v]
        call = next((v for o, v in options if o in ("-c", "--call")), "")
        if not packages and not rest:
            return shell(call) if call else fallback
        found = parse_npm(packages[0] if packages else rest[0])
        remaining = rest[1:]
        if rest and rest[0] == "--":
            remaining = rest[2:]
        found = replace(found, extras=tuple(packages[1:]), rest=tuple(a for i, a in enumerate(remaining) if not (i == 0 and a == "--")))
        return _bridge(found)
    if name in ("uvx",) or (name == "uv" and args[:2] == ["tool", "run"]) or (name == "pipx" and args[:1] == ["run"]):
        options, rest = split_options(args if name == "uvx" else args[2:] if name == "uv" else args[1:], (*_UV_VALUES, "--spec"))
        source = next((v for o, v in options if o in ("--from", "--spec")), None)
        if not source and not rest:
            return fallback
        found = parse_pypi(source or rest[0])
        return _bridge(replace(found, runner="pipx" if name == "pipx" else "uvx", extras=tuple(v for o, v in options if o == "--with"), rest=tuple(rest[1:])))
    if name == "uv":
        options, rest = split_options(args, _UV_VALUES)
        directory = next((v for o, v in options if o in ("--directory", "--project")), None)
        if rest[:1] == ["run"]:
            more, rest = split_options(rest[1:], _UV_VALUES)
            options += more
            directory = next((v for o, v in options if o in ("--directory", "--project")), directory)
            module = next((v for o, v in options if o in ("-m", "--module")), None)
            extras = tuple(v for o, v in options if o == "--with")
            if module:
                found = analyse("python", ["-m", module, *rest], directory or cwd, _depth=_depth + 1)
            elif rest and _SCRIPT.search(rest[0]):
                found = _local("uv", rest[0], directory or cwd, rest[1:])
            else:
                found = inner(rest, directory)
            if directory and found.path is None and found.package is None:
                directory = _absolute(directory, cwd)
                found = replace(found, identity=f"path:{directory}#{executable(rest[0]) if rest else ''}".rstrip("#"), path=directory, origin="local")
            return replace(found, runner="uv", extras=extras)
        return fallback
    if name in ("docker", "podman", "nerdctl") and (args[:1] == ["run"] or args[:2] == ["container", "run"]):
        options, rest = split_options(args[1:] if args[0] == "run" else args[2:], _DOCKER_VALUES)
        if not rest:
            return fallback
        return replace(parse_image(rest[0]), runner=name, container=tuple(options), rest=tuple(rest[1:]))
    if re.fullmatch(r"python(?:w|\d+(?:\.\d+)?)?|py|pypy\d*", name):
        args = [a for a in args if not re.fullmatch(r"-3(?:\.\d+)?(?:-\d+)?", a)] if name == "py" else args
        options: list[tuple[str, str]] = []
        rest = list(args)
        while rest and rest[0].startswith("-") and rest[0] not in ("-m", "-c", "-"):
            options.append((rest.pop(0), ""))
            if options[-1][0] in _PYTHON_VALUES and rest:
                rest.pop(0)
        if rest[:1] == ["-m"] and len(rest) > 1:
            return Launch("python", f"module:{rest[1]}", package=None, path=cwd, origin="local", rest=tuple(rest[2:]))
        if rest[:1] == ["-c"]:
            return replace(fallback, runner="python", shell_text=None)
        return _local("python", rest[0], cwd, rest[1:]) if rest else fallback
    if name in ("node", "tsx", "ts-node", "bun", "deno", "nodejs", "java", "dotnet", "ruby", "php", "go", "cargo"):
        options, rest = split_options(args, _NODE_VALUES)
        if name in ("bun", "deno", "tsx", "go") and rest[:1] in (["run"], ["watch"]):
            more, rest = split_options(rest[1:], _NODE_VALUES)
            options += more
        if name == "java":
            jar = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-jar"), None)
            return _local("java", jar, cwd, args[args.index(jar) + 1 :]) if jar else fallback
        if name == "dotnet" and rest[:1] == ["run"]:
            project = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "--project"), None)
            return _local("dotnet", project, cwd, []) if project else fallback
        if rest and rest[0].startswith(("http://", "https://", "npm:", "jsr:")):
            found = parse_npm(rest[0].removeprefix("npm:")) if not rest[0].startswith("jsr:") else Launch(name, rest[0], package=rest[0], pinned=False)
            return replace(found, runner=name, rest=tuple(rest[1:]))
        if name == "go" and rest and "@" in rest[0]:
            module, _, version = rest[0].partition("@")
            return Launch("go", f"go:{module}", "go", module, version, bool(re.match(r"v\d+\.\d+\.\d+", version)), rest=tuple(rest[1:]))
        return _local(name, rest[0], cwd, rest[1:]) if rest else fallback
    if name in ("mcp", "fastmcp") and args[:1] == ["run"]:
        _, rest = split_options(args[1:], ("-t", "--transport", "--host", "--port", "-p"))
        if rest:
            if rest[0].startswith(("http://", "https://")):
                return Launch(name, f"url:{normal_url(rest[0])}", url=rest[0], rest=tuple(rest[1:]))
            return _local(name, rest[0], cwd, rest[1:])
    return fallback


def _bridge(found: Launch) -> Launch:
    """A package that only relays to a remote server takes the identity of that server."""
    if found.package in _BRIDGES:
        url = next((a for a in found.rest if a.startswith(("http://", "https://"))), None)
        if url:
            return replace(found, identity=f"url:{normal_url(url)}", url=url)
    return found


def for_url(url: str) -> Launch:
    return Launch("url", f"url:{normal_url(url)}", url=url)


def display_name(launch: Launch) -> str:
    """A short name for a server that has none: the last part of its identity."""
    kind, _, rest = launch.identity.partition(":")
    if kind == "url":
        return urllib.parse.urlsplit(rest).hostname or rest
    return re.split(r"[\\/]", rest.rstrip("\\/"))[-1] or rest
