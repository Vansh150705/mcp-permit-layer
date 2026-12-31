"""What a launch command really starts.

``npx -y @scope/server@1.2.3 /data`` starts an npm package, ``cmd /c npx …``
starts the same one, ``npx mcp-remote https://…`` is a bridge to a remote
server. The answer gives a server its identity across clients, says whether its
version is fixed, and where its source may be. Nothing here runs or reads
anything: a command is only a list of strings.
"""

from __future__ import annotations

import hashlib
import ntpath
import posixpath
import re
import shlex
import urllib.parse
from dataclasses import dataclass, field, replace
from typing import Iterable

from permitlayer_platform.redact import is_generated, redact_args

EXACT_NPM = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
EXACT_PYPI = re.compile(r"\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[0-9A-Za-z.]+)?\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SHELL_META = re.compile(r"[|&;<>`\n]|\$\(")
_SHELLS = ("sh", "bash", "zsh", "dash", "fish", "ksh")
# Programs whose name says nothing about the server, because they start whatever their arguments say.
_STARTERS = (
    *_SHELLS, "cmd", "powershell", "pwsh", "wsl", "env", "sudo", "doas", "su", "nohup", "nice", "time", "timeout", "setsid", "stdbuf", "xargs", "command", "exec",
    "start", "osascript", "cscript", "wscript", "mshta", "rundll32", "busybox", "screen", "tmux", "systemd-run", "bwrap", "firejail", "flatpak", "snap",
    "npx", "npm", "pnpm", "pnpx", "yarn", "corepack", "bun", "bunx", "deno", "node", "nodejs", "tsx", "ts-node", "cross-env", "dotenv", "dotenvx",
    "uv", "uvx", "pipx", "poetry", "pdm", "hatch", "rye", "pipenv", "pixi", "conda", "mamba", "micromamba", "py", "uvicorn", "gunicorn", "hypercorn",
    "java", "mvn", "gradle", "dotnet", "ruby", "bundle", "rake", "php", "perl", "lua", "julia", "rscript", "elixir", "mix", "go", "cargo", "swift",
    "make", "just", "task", "docker", "docker-compose", "podman", "nerdctl", "kubectl", "ssh", "nix", "nix-shell", "mise", "asdf", "direnv",
    "op", "doppler", "infisical", "chamber", "aws-vault", "mcp", "fastmcp",
)  # fmt: skip
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_ROOTED = re.compile(r"\"?(?:[A-Za-z]:[\\/]|[\\/]|\.{1,2}[\\/]|~)")
_FROM_ROOT = re.compile(r"[A-Za-z]:[\\/]|[\\/]|~|\$|%\w+%")  # nobody knows here where "$HOME/x" is, but it is not below the directory at hand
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
_PYTHON = re.compile(r"python(?:w|\d+(?:\.\d+)?)?|py|pypy\d*")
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


def _digest(*texts: str) -> str:
    """Tells apart what has no better name. Credentials are taken out first, so it neither depends on them nor says anything about them."""
    shown = re.sub(r"\[redacted [^\]]*\]", "[redacted]", "\0".join(redact_args(texts)))
    return hashlib.sha256(shown.encode("utf-8", "replace")).hexdigest()[:12]


def _bare(address: str) -> str:
    """An address without credentials, query and fragment. Takes any text."""
    scheme, mark, rest = address.partition("://")
    if not mark:
        return address
    authority, path = re.match(r"([^/?#]*)([^?#]*)", rest).groups()
    return f"{scheme}{mark}{authority.rpartition('@')[2]}{path}"


def normal_url(url: str) -> str:
    """A URL as an identity: no credentials, query, fragment or default port; lower-case host. Takes any text.

    A random path segment stands for an account and is as good as a password.
    Its digest takes its place, so that two accounts stay two servers.
    """
    url = url.strip()
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = (parts.hostname or "").rstrip(".").lower(), parts.port
    except ValueError:  # brackets or a port that make no sense
        return _bare(url)
    if not host:  # "${MCP_URL}"
        return _bare(url)
    if ":" in host:
        host = f"[{host}]"
    scheme = parts.scheme.lower()
    path = "/".join(f"~{hashlib.sha256(part.encode()).hexdigest()[:12]}" if is_generated(part) else part for part in parts.path.rstrip("/").split("/"))
    return f"{scheme}://{host}{'' if port in (None, {'https': 443, 'http': 80}.get(scheme)) else f':{port}'}{path}"


def normal_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_npm(spec: str) -> Launch:
    """An npm package specifier: ``name``, ``@scope/name@range``, a git or tarball address, a local path."""
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"[A-Za-z]:[\\/]", spec):
        path = spec.removeprefix("file:")
        return Launch("npx", f"path:{path}", "npm", None, None, None, "local", path)
    if re.match(r"(?:git\+|git:|git@|github:|gitlab:|bitbucket:)", spec) or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.+)?", spec):
        address, _, reference = spec.partition("#")
        address = _bare(address)
        return Launch("npx", f"git:{address}", "npm", address, reference or None, bool(COMMIT.match(reference)), "git")
    if spec.startswith(("http://", "https://")):
        return Launch("npx", f"tarball:{normal_url(spec)}", "npm", normal_url(spec), None, False, "url")
    at = spec.find("@", 1)
    name, version = (spec, None) if at < 0 else (spec[:at], spec[at + 1 :] or None)
    return Launch("npx", f"npm:{name.lower()}", "npm", name, version, bool(version and EXACT_NPM.match(version)))


def _repository(address: str) -> tuple[str, str]:
    """The repository and the reference in ``git+https://host/path@reference#subdirectory=dir``, without credentials."""
    scheme, mark, rest = _bare(address).partition("://")
    host, slash, path = rest.partition("/")
    path, _, reference = path.rpartition("@") if "@" in path else (path, "", "")
    folder = re.search(r"[#&]subdirectory=([^&]+)", address)  # one repository can hold several packages
    return f"{scheme}{mark}{host}{slash}{path}{f'#subdirectory={folder[1]}' if folder else ''}", reference


def parse_pypi(spec: str) -> Launch:
    """A PyPI requirement as uv and pipx accept it: ``name``, ``name==1``, ``name@1``, a git or file address."""
    spec = spec.strip()
    named = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*@\s*(git\+.+|https?://.+)\Z", spec)
    address = named.group(2) if named else spec
    if address.startswith("git+"):
        base, reference = _repository(address)
        return Launch("uvx", f"git:{base}", "pypi", named.group(1) if named else base, reference or None, bool(COMMIT.match(reference)), "git")
    if address.startswith(("http://", "https://")):
        return Launch("uvx", f"tarball:{normal_url(address)}", "pypi", named.group(1) if named else normal_url(address), None, False, "url")
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"[A-Za-z]:[\\/]", spec) or spec.endswith((".whl", ".tar.gz")):
        path = spec.removeprefix("file://")
        return Launch("uvx", f"path:{path}", "pypi", None, None, None, "local", path)
    match = re.match(r"([A-Za-z0-9][\w.-]*?)(?:\[[^\]]*\])?\s*(?:(===?|[<>~!]=?|@)\s*(.+))?\Z", spec)
    if not match:
        return Launch("uvx", f"command:{_bare(spec)}", "pypi", None, None, None)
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


def absolute(path: str, directory: str | None) -> str:
    """*path* as seen from *directory*, by its text alone: nothing is looked up. Knows Windows and POSIX paths on either system."""
    if directory and not _FROM_ROOT.match(path):
        path = f"{directory}/{path}"
    form = ntpath if re.match(r"[A-Za-z]:|\\|\.{1,2}\\", path) else posixpath
    return form.normpath(path)


def _local(runner: str, path: str, cwd: str | None, rest: list[str]) -> Launch:
    path = absolute(re.sub(r"(\.(?:py|js|ts|mjs|cjs)):[A-Za-z_][\w.]*\Z", r"\1", path), cwd)  # "server.py:app"
    return Launch(runner, f"path:{path}", path=path, origin="local", rest=tuple(rest))


def analyse(command: str, args: Iterable[str], cwd: str | None = None, *, _depth: int = 0) -> Launch:
    """Work out what *command* starts. Never fails: an unknown program is a ``command:``.

    When that program only starts others, a digest of its arguments is part of
    the identity: a review of one ``bash -c`` must not cover the next.
    """
    command, args = command.strip(), [str(a) for a in args]
    line = not args and bool(re.search(r"\s", command)) and not _ROOTED.match(command)  # a whole command line in one string
    words = [word for word in command.split() if not _ASSIGNMENT.match(word)] if line else [command]
    name = executable(words[0]) if words else ""
    general = line or name in _STARTERS or _PYTHON.fullmatch(name)
    fallback = Launch("binary", f"command:{name}#{_digest(cwd or '', command if line else '', *args)}" if general else f"command:{name}", rest=tuple(args))
    if re.search(r"[\\/]", command) and not general:
        fallback = _local("binary", command, cwd, args)
    if _depth > 4:
        return fallback

    def inner(rest: list[str], directory: str | None = None) -> Launch:
        return analyse(rest[0], rest[1:], directory or cwd, _depth=_depth + 1) if rest else fallback

    def package(found: Launch) -> Launch:
        return replace(_local(found.runner, found.path, cwd, []), ecosystem=found.ecosystem) if found.origin == "local" and found.path else found

    def value(name: str) -> str | None:
        return next((args[i + 1] for i, arg in enumerate(args[:-1]) if arg == name), None)

    def shell(text: str) -> Launch:
        if SHELL_META.search(text):
            return replace(fallback, runner="shell", shell_text=text)
        try:
            words = shlex.split(text, posix=True)
        except ValueError:
            return replace(fallback, runner="shell", shell_text=text)
        while words and _ASSIGNMENT.match(words[0]):  # NAME=value before the program
            words.pop(0)
        return replace(inner(words), shell_text=text)

    if line:  # some clients split it, others hand it to a shell
        return shell(command)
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
        while rest and (rest[0].startswith("-") or _ASSIGNMENT.match(rest[0])):
            rest.pop(0)
        return inner(rest)

    if name in ("npx", "bunx", "pnpx") or (name, *args[:1]) in (("npm", "exec"), ("npm", "x"), ("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"), ("bun", "x")):
        options, rest = split_options(args if name in ("npx", "bunx", "pnpx") else args[1:], _NPM_VALUES)
        packages = [v for o, v in options if o in ("-p", "--package") and v]
        call = next((v for o, v in options if o in ("-c", "--call")), "")
        if not packages and not rest:
            return shell(call) if call else fallback
        found = package(parse_npm(packages[0] if packages else rest[0]))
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
        found = package(parse_pypi(source or rest[0]))
        return _bridge(replace(found, runner="pipx" if name == "pipx" else "uvx", extras=tuple(v for o, v in options if o == "--with"), rest=tuple(rest[1:])))
    if name == "uv":
        options, rest = split_options(args, _UV_VALUES)
        if rest[:1] != ["run"]:
            return fallback
        more, rest = split_options(rest[1:], _UV_VALUES)
        given = {name: value for name, value in reversed([*options, *more])}
        start = absolute(given["--directory"], cwd) if "--directory" in given else cwd
        project = absolute(given["--project"], start) if "--project" in given else start  # where the program is installed; paths are seen from the start
        module = given.get("-m") or given.get("--module")
        if module:
            found = analyse("python", ["-m", module, *rest], project, _depth=_depth + 1)
        elif rest and _SCRIPT.search(rest[0]):
            found = _local("uv", rest[0], start or project, rest[1:])
        else:
            found = inner(rest, start)
        if found.path is None and found.package is None and found.url is None:  # a program of the project's own environment
            found = replace(found, identity=f"path:{project}#{executable(rest[0])}", path=project, origin="local") if project and rest else fallback
        return replace(found, runner="uv", extras=tuple(v for o, v in (*options, *more) if o == "--with"))
    if name in ("docker", "podman", "nerdctl") and (args[:1] == ["run"] or args[:2] == ["container", "run"]):
        options, rest = split_options(args[1:] if args[0] == "run" else args[2:], _DOCKER_VALUES)
        if not rest:
            return fallback
        return replace(parse_image(rest[0]), runner=name, container=tuple(options), rest=tuple(rest[1:]))
    if _PYTHON.fullmatch(name):
        args = [a for a in args if not re.fullmatch(r"-3(?:\.\d+)?(?:-\d+)?", a)] if name == "py" else args
        options: list[tuple[str, str]] = []
        rest = list(args)
        while rest and rest[0].startswith("-") and rest[0] not in ("-m", "-c", "-"):
            options.append((rest.pop(0), ""))
            if options[-1][0] in _PYTHON_VALUES and rest:
                rest.pop(0)
        if rest[:1] == ["-m"] and len(rest) > 1:  # Python looks in the directory it starts in first
            where = absolute(cwd, None) if cwd else None
            return Launch("python", f"path:{where}#{rest[1]}" if where else f"module:{rest[1]}", path=where, origin="local", rest=tuple(rest[2:]))
        if rest[:1] in (["-c"], ["-"]):
            return replace(fallback, runner="python")
        return _local("python", rest[0], cwd, rest[1:]) if rest else fallback
    if name in ("node", "tsx", "ts-node", "bun", "deno", "nodejs", "java", "dotnet", "ruby", "php", "go", "cargo"):
        options, rest = split_options(args, _NODE_VALUES)
        if name in ("bun", "deno", "tsx", "go") and rest[:1] in (["run"], ["watch"]):
            more, rest = split_options(rest[1:], _NODE_VALUES)
            options += more
        if any(option in ("-e", "--eval", "-p", "--print", "-pe") or (name, option) == ("php", "-r") for option, _ in options):
            return replace(fallback, runner=name)  # the program is the argument itself
        if name == "java":
            jar = value("-jar")
            return _local("java", jar, cwd, args[args.index(jar) + 1 :]) if jar else fallback
        if name == "cargo" or (name == "dotnet" and rest[:1] == ["run"]):
            project = value("--manifest-path" if name == "cargo" else "--project")
            return _local(name, project, cwd, []) if project else fallback
        if rest and rest[0].startswith(("http://", "https://", "npm:", "jsr:")):
            found = parse_npm(rest[0].removeprefix("npm:")) if not rest[0].startswith("jsr:") else Launch(name, rest[0], package=rest[0], pinned=False)
            return replace(found, runner=name, rest=tuple(rest[1:]))
        if name == "go" and rest and "@" in rest[0]:
            module, _, version = rest[0].partition("@")
            return Launch("go", f"go:{module}", "go", module, version, bool(re.match(r"v\d+\.\d+\.\d+", version)), rest=tuple(rest[1:]))
        if name in ("bun", "deno", "dotnet") and rest and not (_SCRIPT.search(rest[0]) or re.search(r"[\\/]", rest[0])):
            return fallback  # the name of a task or a tool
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
        return re.sub(r":\d+\Z", "", rest.partition("://")[2].partition("/")[0]).strip("[]") or rest
    return re.split(r"[\\/]", rest.rstrip("\\/"))[-1] or rest
