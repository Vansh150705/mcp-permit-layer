"""What a launch command really starts.

``npx -y @scope/server@1.2.3 /data`` starts an npm package, ``cmd /c npx …``
starts the same one, ``npx mcp-remote https://…`` is a bridge to a remote
server. The answer gives a server its identity across clients, says whether its
version is fixed, and where its source may be. Nothing here runs or reads
anything: a command is only a list of strings.

A package, a file or an address is named only when every word in front of it was
understood (``programs``). People review by name, so a wrong name is worse than
none. What a name leaves open is told apart by a digest of the whole command.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import dataclass, replace
from functools import cached_property, partial
from typing import Any, Callable, Iterable, Iterator

from permitlayer_platform import programs
from permitlayer_platform.addresses import fault, normal_url
from permitlayer_platform.packages import EXACT_NPM, FROM_ROOT, SCHEME, WEB, Launch, absolute, file_path, parse_image, parse_npm, parse_pypi, requirements
from permitlayer_platform.programs import Unclear
from permitlayer_platform.redact import redact_args

MAX_IDENTITY = 2000
_MAX_DEPTH = 6  # commands within commands
Options = list[tuple[str, str]]

SHELL_META = re.compile(r"[|&;<>`\r\n]|\$\(")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_ROOTED = re.compile(r"(?:[A-Za-z]:[\\/]|[\\/]|\.{1,2}[\\/]|~)")
_SCRIPT = re.compile(r"\.(?:py|pyw|js|mjs|cjs|ts|mts|cts|tsx|jar|dll|rb|php|sh|ps1|bat|cmd)\Z", re.IGNORECASE)
_PLAIN_NAME = re.compile(r"\w[\w.+@-]*")
_VERSIONED = re.compile(r"(python|pypy|php|ruby|perl|lua|node|java|pip|bash|zsh|ksh|dash|tclsh|guile)(?:w|-?\d+(?:\.\d+)*t?)")
_INTERPRETER = re.compile(r"(?:pythonw?|cpython|pypy|graalpy|pyodide)(?:[@\d<>=~!].*)?\Z", re.IGNORECASE)  # what uvx takes for a Python instead of a package
_INSTALLED = re.compile(r".*[\\/]node_modules[\\/](?P<name>(?:@[^\\/]+[\\/])?[^\\/]+)[\\/]", re.DOTALL)
_PRELOADS = ("--require", "--import", "--preload", "--loader", "--experimental-loader", "--compiler", "--transpiler")

# Programs whose name says nothing about the server, because they start whatever their arguments or their own settings say. Those with a reader count as well.
_GENERAL = frozenset("""
    . source eval coproc builtin trap iex invoke-expression invoke-command start-process saps start call if for forfiles wsl doas su timeout setsid stdbuf xargs osascript
    cscript wscript mshta rundll32 regsvr32 msiexec wmic schtasks explorer conhost busybox toybox screen tmux systemd-run bwrap firejail flatpak snap unshare chroot nsenter script expect parallel watch entr find awk sed vim
    corepack cross-env dotenv dotenvx electron zx nodemon pm2 concurrently poetry pdm hatch rye pipenv pixi conda mamba micromamba pip uvicorn gunicorn hypercorn flask
    streamlit jupyter ipython mvn gradle groovy kotlin scala clojure jbang bundle rake perl lua luajit tclsh guile racket julia rscript elixir mix erl escript ghc
    runghc stack cabal ocaml swift dnx dotnet-script csi tsc make just task cmake ninja docker-compose kubectl ssh mosh nix nix-shell nix-build mise asdf direnv devbox
    op doppler infisical chamber aws-vault vault teller sops mcpm mcpo thv smithery mcp-inspector
""".split())
_GENERAL_MODULES = frozenset("""
    runpy pdb cProfile profile trace timeit code pip ensurepip venv idlelib asyncio unittest doctest debugpy coverage pytest IPython ipykernel jupyter watchfiles watchdog flask
    django streamlit honcho invoke xonsh poetry hatch pdm mcpo
""".split())
_GENERAL_IMAGES = frozenset("""
    python pypy node ubuntu debian alpine busybox bash fedora centos rockylinux almalinux amazonlinux archlinux opensuse/leap golang rust ruby php perl openjdk
    eclipse-temurin amazoncorretto gradle maven elixir erlang haskell swift julia buildpack-deps docker nixos/nix denoland/deno oven/bun astral/uv ghcr.io/astral-sh/uv
    curlimages/curl alpine/git supercorp/supergateway mcr.microsoft.com/playwright mcr.microsoft.com/powershell mcr.microsoft.com/dotnet/sdk
    mcr.microsoft.com/dotnet/runtime mcr.microsoft.com/dotnet/aspnet mcr.microsoft.com/devcontainers/base mcr.microsoft.com/devcontainers/python
    mcr.microsoft.com/devcontainers/javascript-node registry.access.redhat.com/ubi8/ubi registry.access.redhat.com/ubi9/ubi
""".split())
# Packages that start, or reach, what their arguments say. The value is the reader that can tell what that is, if there is one.
_STARTS: dict[str, str | None] = {
    "npm:tsx": "tsx", "npm:ts-node": "ts-node", "npm:mcp-remote": "mcp-remote", "npm:@geelen/mcp-remote": "mcp-remote", "npm:supergateway": "supergateway",
    "pypi:fastmcp": "fastmcp", "pypi:mcp": "mcp", "pypi:mcp-proxy": "mcp-proxy",
    **dict.fromkeys("npm:" + name for name in """
        @smithery/cli @modelcontextprotocol/inspector @wong2/mcp-cli mcporter mcp-proxy dotenv-cli @dotenvx/dotenvx cross-env env-cmd concurrently nodemon pm2 forever zx electron
        corepack npm npx pnpm yarn bun bunx deno deno-bin node @babel/node vite-node jiti esno sucrase npm-run-all npm-run-all2 uvx
    """.split()),
    **dict.fromkeys("pypi:" + name for name in """
        uvicorn gunicorn hypercorn uv uvx pipx pip poetry pdm hatch python ipython jupyter jupyterlab streamlit mcpo mcpm nodeenv nodejs-bin watchfiles honcho debugpy coverage
        pytest invoke fabric ansible-core xonsh
    """.split()),
}  # fmt: skip
_CONTAINER_TOOLS = ("docker", "podman", "nerdctl")
_CONTAINER_VARIABLES = ("-e", "--env", "-l", "--label")
_PODMAN_FILE = re.compile(r"(?:docker-archive|docker-daemon|oci-archive|oci|dir|sif|containers-storage):")
_DEFAULT_SOURCES = ("https://registry.npmjs.org", "https://pypi.org/simple")
_NPM_SOURCES = ("registry", "userconfig", "globalconfig", "prefix", "workspace")
_PYTHON_SOURCES = (
    "--index", "--default-index", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--config-file", "--with-requirements", "-c", "--constraints", "--constraint",
    "-b", "--build-constraints", "--build-constraint", "--overrides", "--override", "--pip-args",
)  # fmt: skip


def executable(command: str) -> str:
    """The bare name of a program: no directory, no Windows suffix, lower case."""
    name = re.split(r"[\\/]", command.strip().strip('"'))[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1|com)\Z", "", name)


def _kind(program: str) -> str:
    """The name without a version: ``python3.12`` is python."""
    match = _VERSIONED.fullmatch(name := executable(program))
    return match[1] if match else name


def _starts_others(program: str) -> bool:
    return _kind(program) in _READERS or _kind(program) in _GENERAL


def _is_general(program: str) -> bool:
    return _starts_others(program) or not _PLAIN_NAME.fullmatch(program)


def _of(options: Options, *names: str) -> list[str]:
    return [value for name, value in options if name in names and value]


def _has(options: Options, *names: str) -> bool:
    return any(name in names for name, _ in options)


class _Argument(str):
    """An argument of the entry. It keeps its position when one reader hands it to the next; what is cut out of a text has none."""

    position: int


def _arguments(words: Iterable[str]) -> Iterator[_Argument]:
    for position, word in enumerate(words):
        argument = _Argument(word)
        argument.position = position
        yield argument


def _positions(words: Iterable[str]) -> tuple[int, ...]:
    return tuple(word.position for word in words if isinstance(word, _Argument))


def _assignments(words: list[str]) -> tuple[tuple[tuple[str, str], ...], list[str]]:
    """``NAME=value`` in front of a program, and the program with its arguments."""
    count = next((at for at, word in enumerate(words) if not _ASSIGNMENT.match(word)), len(words))
    return tuple(tuple(word.split("=", 1)) for word in words[:count]), words[count:]


def _split(text: str, windows: bool) -> list[str]:
    try:
        words = shlex.split(text, posix=not windows)
    except ValueError:  # an open quotation
        return []
    return [re.sub(r'\A"([^"]*)"\Z', r"\1", word) for word in words] if windows else words


class _Whole:
    """The command of an entry, with all that is nested in it."""

    def __init__(self, *words: str) -> None:
        self.words = words

    @cached_property
    def digest(self) -> str:
        """Tells apart what has no better name. Credentials are taken out first, so it neither depends on them nor says anything about them."""
        words = [word.replace("[redacted", "[\0redacted") for word in self.words]  # only what is taken out here counts as taken out
        shown = [re.sub(r"\[redacted [^\]]*\]", "[redacted]", word) for word in redact_args(words)]
        return hashlib.sha256(json.dumps(shown).encode()).hexdigest()[:12]


@dataclass(frozen=True)
class _Line:
    """One command: that of the entry, or one that another command starts."""

    command: str
    args: tuple[str, ...]
    cwd: str | None
    whole: _Whole
    depth: int = 0

    @property
    def name(self) -> str:
        return _kind(self.command)

    def unknown(self, runner: str = "binary", **more: Any) -> Launch:
        """It starts something, and its name alone does not say what."""
        return Launch(runner, f"command:{executable(self.command)[:200]}", digest=self.whole.digest, rest=self.args, **more)

    def inner(self, words: Iterable[str]) -> Launch:
        command, *args = words
        return _read(_Line(command, tuple(args), self.cwd, self.whole, self.depth + 1))

    def at(self, options: Options, *names: str) -> "_Line":
        """The same command in the directory that the last option with one of these names gives."""
        given = _of(options, *names)
        return replace(self, cwd=absolute(given[-1], self.cwd)) if given else self

    def local(self, runner: str, path: str, rest: Iterable[str] = (), *, fetches: bool = False) -> Launch:
        """A script, a program or a directory on this machine. A program that *fetches* also takes an address."""
        if not path.strip() or SCHEME.match(path) and (not fetches or not WEB.match(path) or fault(path)):
            raise Unclear(path)
        if re.match(r"[A-Za-z_]\w*=", path):  # a variable, which only env or a shell would set
            raise Unclear(path)
        if SCHEME.match(path):
            return Launch(runner, f"script:{normal_url(path)}", package=normal_url(path), pinned=False, origin="url", rest=tuple(rest))
        if path == "-":  # what comes in
            return self.unknown(runner)
        path = absolute(path, self.cwd)
        return Launch(runner, f"path:{path}", path=path, origin="local", rest=tuple(rest))

    def remote(self, address: str, rest: Iterable[str] = ()) -> Launch:
        if not WEB.match(address) or fault(address):
            raise Unclear(address)
        return Launch(self.name, f"url:{normal_url(address)}", url=address, rest=tuple(rest))

    def sources(self, options: Options, *names: str) -> tuple[tuple[str, str], ...]:
        """The places that these options name for packages, as an identity names them. Left out is what holds without them."""
        found = [(name, value if name in ("workspace", "--pip-args") else self._place(value)) for name, value in options if name in names and value]
        return tuple(dict.fromkeys(pair for pair in found if pair[1] not in _DEFAULT_SOURCES))

    def _place(self, text: str) -> str:
        address = text.partition("=")[2] if re.match(r"[\w.-]+=[A-Za-z][\w+.-]*://", text) else text  # uv: --index name=https://…
        if not SCHEME.match(address):
            return absolute(address, self.cwd)
        if fault(address):
            raise Unclear(text)
        return normal_url(address)

    def placed(self, found: Launch) -> Launch:
        """A package, with its path as seen from this directory if it is a local one."""
        if found.origin != "local" or not found.path:
            return found
        path = absolute(found.path, self.cwd)
        return replace(found, subject=f"path:{path}", path=path)

    def shell(self, text: str, *, windows: bool = False) -> Launch:
        """Text for a shell: one plain command, or something that only the shell can take apart."""
        words = [] if SHELL_META.search(text) or windows and "^" in text else _split(text, windows)
        variables, words = ((), words) if windows else _assignments(words)
        if not words:
            return self.unknown("shell", shell_text=text)
        found = self.inner(words)
        return replace(found, shell_text=text, variables=(*variables, *found.variables))


def analyse(command: str, args: Iterable[str], cwd: str | None = None) -> Launch:
    """Work out what *command* starts. Never fails.

    What is not understood stays a ``command:``, and ``unclear`` holds the word.
    Where a name leaves open what starts, a digest of the whole command is part
    of the identity: a review of one ``bash -c`` must not cover the next.
    """
    command, words = re.sub(r'\A"([^"]*)"\Z', r"\1", command.strip()), tuple(_arguments(args))
    line = _Line(command, words, cwd, _Whole(cwd or "", command, *words))
    text = None
    if not words and re.search(r"\s", command) and not _ROOTED.match(command):  # a whole command line in one string: some clients split it, others hand it to a shell
        text = command
        line = replace(line, command=next((word for word in command.split() if not _ASSIGNMENT.match(word)), command))
    try:
        found = _read(line) if text is None else line.shell(text, windows="\\" in text)
    except Unclear as exc:
        return line.unknown(unclear=exc.word)
    return found if len(found.identity) <= MAX_IDENTITY else line.unknown(unclear=max((command, *words), key=len))


def _read(line: _Line) -> Launch:
    if line.depth > _MAX_DEPTH:
        raise Unclear(line.command)
    slash = re.search(r"[\\/]", line.command)
    if reader := _READERS.get(line.name):
        found = reader(line)
        if slash and not FROM_ROOT.match(line.command) and found.subject.partition(":")[0] not in ("path", "module", "command"):
            raise Unclear(line.command)  # any file of a project can be called npx: what it does with the name of a package is not known
        return found
    if line.name in _GENERAL or not _PLAIN_NAME.fullmatch(executable(line.command)):
        return line.unknown()
    return line.local("binary", line.command, line.args) if slash else Launch("binary", f"command:{executable(line.command)}", rest=line.args)


# -- shells, and programs that start another one ---------------------------------------------------------


def _shell(line: _Line) -> Launch:
    options, words = (programs.FISH if line.name == "fish" else programs.SHELL).read(line.args)
    if words and re.match(r"\+|-\Z", words[0]):  # an option as well, or the end of them
        raise Unclear(words[0])
    if _has(options, "-c", "--command"):
        text = _of(options, "-c", "--command") or words
        return line.shell(text[0]) if text else line.unknown()
    return line.local("shell", words[0], words[1:]) if words and not _has(options, "-s") else line.unknown()


def _cmd(line: _Line) -> Launch:
    for at, switch in enumerate(line.args, 1):
        if switch.lower() in ("/c", "/k"):
            words = line.args[at:]
            text = " ".join(words)
            return line.shell(text, windows=True) if len(words) < 2 or SHELL_META.search(text) or "^" in text else line.inner(words)
        if switch.lower() not in programs.CMD_SWITCHES:
            raise Unclear(switch)
    return line.unknown()


def _powershell(line: _Line) -> Launch:
    options, words = programs.POWERSHELL.read(line.args)
    name, value = options[-1] if options else ("", "")
    line = line.at(options, "-workingdirectory", "-wd")
    if name in ("-file", "-f"):
        return line.local("shell", value, words)
    if name not in ("-command", "-c"):
        return line.unknown("shell", shell_text=" ".join(line.args))
    text = " ".join([value, *words])
    words = text.split()
    if words and all(re.fullmatch(r"[\w./\\:~+=%-]+(?:@[\w.^~-]+)?", word) for word in words):
        return replace(line.inner(words), shell_text=text)
    return line.unknown("shell", shell_text=text)


def _wrapper(line: _Line) -> Launch:
    if line.depth > _MAX_DEPTH:
        raise Unclear(line.command)
    options, words = programs.WRAPPERS[line.name].read(line.args)
    line = line.at(options, *(("-C", "--chdir") if line.name == "env" else ("-D", "--chdir")))
    if text := _of(options, "-S", "--split-string") if line.name == "env" else None:
        if re.search(r"[\\$#'\"]", text[0]):
            raise Unclear(text[0])
        return _wrapper(replace(line, args=(*text[0].split(), *words), depth=line.depth + 1))
    variables: tuple[tuple[str, str], ...] = ()
    front = words
    if line.name in ("env", "sudo"):
        front = words[1:] if line.name == "env" and words[:1] == ["-"] else words
        variables, words = _assignments(front)
    if not words:
        return line.unknown()
    found = line.inner(words)
    return replace(found, variables=(*variables, *found.variables), assigned=(*_positions(front[: len(variables)]), *found.assigned))


# -- packages --------------------------------------------------------------------------------------------


def _packaged(
    line: _Line, runner: str, parse: Callable[[str], Launch], packages: list[str], words: list[str], extras: Iterable[Launch] = (), sources: tuple[tuple[str, str], ...] = (),
) -> Launch:  # fmt: skip
    """A program out of a package. Without *packages*, the first word names the package, and its program is called the same."""
    if not packages and not words:
        return line.unknown()
    found, *more = [line.placed(parse(text)) for text in packages or words[:1]]
    program, args = words[0] if packages and words else None, words[1:]
    found = replace(found, runner=runner, extras=(*more, *extras), sources=sources, rest=tuple(args))
    reader = _STARTS.get(found.subject)
    if reader and not more and program in (None, reader):
        try:
            inner = line.inner([reader, *args])
        except Unclear as exc:
            return replace(found, digest=line.whole.digest, unclear=exc.word)
        if inner.subject.startswith("command:"):
            return replace(found, digest=line.whole.digest, shell_text=inner.shell_text)
        return replace(
            found, subject=inner.subject, path=inner.path, url=inner.url, digest=inner.digest, loads=inner.loads, extras=(*found.extras, *inner.extras), rest=inner.rest,
        )  # fmt: skip
    if found.subject in _STARTS or program and _is_general(program):
        return replace(found, digest=line.whole.digest)
    return found


def _npm(line: _Line) -> Launch:
    if line.name == "npm" and not {"exec", "x"} & set(line.args):
        return line.unknown()
    options, words = programs.read_npm(line.args, npx=line.name == "npx")
    if line.name == "npm":
        if words[:1] not in (["exec"], ["x"]):
            return line.unknown()
        words = words[1:]
    packages, calls = _of(options, "package"), _of(options, "call")
    if calls:
        if words:  # npm refuses both together
            raise Unclear(words[0])
        if not packages:
            return line.shell(calls[-1])
        words = [] if SHELL_META.search(calls[-1]) else _split(calls[-1], windows=False)
        if not words:
            return line.unknown("shell", shell_text=calls[-1], extras=tuple(line.placed(parse_npm(text)) for text in packages))
    return _packaged(line, "npx", parse_npm, packages, words, sources=line.sources(options, *_NPM_SOURCES))


def _pnpm(line: _Line) -> Launch:
    if line.name == "pnpm" and "dlx" not in line.args:
        return line.unknown()
    options, words = programs.PNPM.read(line.args)
    if line.name == "pnpm":
        if words[:1] != ["dlx"]:
            return line.unknown()
        more, words = programs.PNPM.read(words[1:])
        options += more
    line = line.at(options, "-C", "--dir")
    return _packaged(line, line.name, parse_npm, _of(options, "--package"), words, sources=line.sources(options, "--registry"))


def _yarn(line: _Line) -> Launch:
    if line.args[:1] != ("dlx",):
        return line.unknown()
    options, words = programs.YARN_DLX.read(line.args[1:])
    return _packaged(line, "yarn", parse_npm, _of(options, "-p", "--package"), words)


def _bunx(line: _Line) -> Launch:
    options, words = programs.BUNX.read(line.args)
    return _packaged(line, "bunx", parse_npm, _of(options, "-p", "--package"), words)


def _python_extras(line: _Line, options: Options) -> list[Launch]:
    found = [line.placed(parse_pypi(part)) for text in _of(options, "-w", "--with") for part in requirements(text)]
    return found + [replace(line.local("uvx", path), ecosystem="pypi") for path in _of(options, "--with-editable")]


def _python_sources(line: _Line, options: Options) -> tuple[tuple[str, str], ...]:
    interpreters = [(name, value) for name, value in options if name in ("-p", "--python") and re.search(r"[\\/]", value)]
    return line.sources(options, *_PYTHON_SOURCES) + line.sources(interpreters, "-p", "--python")


def _uv(line: _Line) -> Launch:
    options: Options = []
    words = ["tool", "run", *line.args]
    if line.name == "uv":
        if "run" not in line.args:
            return line.unknown()
        options, words = programs.UV.read(line.args)
    if words[:2] == ["tool", "run"]:
        more, words = programs.UVX.read(words[2:])
        options += more
        line = line.at(options, "--directory")
        package, extras, sources = _of(options, "--from")[-1:], _python_extras(line, options), _python_sources(line, options)
        if _INTERPRETER.match((package or words or [""])[0]):
            found = line.unknown() if package else line.inner(["python", *words[1:]])
            return replace(found, extras=(*found.extras, *extras), sources=(*found.sources, *sources))
        return _packaged(line, "uvx", partial(parse_pypi, tool=True), package, words, extras, sources)
    if words[:1] != ["run"]:
        return line.unknown()
    more, words = programs.UV_RUN.read(words[1:])
    options += more
    line = line.at(options, "--directory")
    project = line.at(options, "--project").cwd  # where the program is installed; paths are seen from the directory
    if not words or words[0] == "-":
        return line.unknown("uv")
    if _has(options, "-m", "--module"):
        found = _module(replace(line, command="python", cwd=project), words[0], words[1:])
    elif _has(options, "-s", "--script", "--gui-script") or _SCRIPT.search(words[0]) or SCHEME.match(words[0]):
        found = line.local("uv", words[0], words[1:], fetches=True)
    else:
        found = line.inner(words)
    if found.path is None and found.package is None and found.url is None:  # a program of the project's own environment
        if not project:
            return line.unknown("uv", shell_text=found.shell_text)
        found = replace(found, subject=f"path:{project}#{executable(words[0])}", path=project, origin="local")
    extras, sources = _python_extras(line, options), _python_sources(line, options)
    return replace(found, runner="uv", extras=(*found.extras, *extras), sources=(*found.sources, *sources))


def _pipx(line: _Line) -> Launch:
    if line.args[:1] != ("run",):
        return line.unknown()
    options, words = programs.PIPX_RUN.read(line.args[1:])
    given = _of(options, "--spec")[-1:]
    if words and (_has(options, "--path") or not given and (_SCRIPT.search(words[0]) or WEB.match(words[0]))):
        return line.local("pipx", words[0], words[1:], fetches=True)
    return _packaged(line, "pipx", parse_pypi, given, words, _python_extras(line, options), _python_sources(line, options))


def _container(line: _Line) -> Launch:
    words = list(line.args[line.args[:1] == ("container",) :])
    if words[:1] != ["run"]:
        return line.unknown()
    front = words[1:]
    options, words = (programs.PODMAN_RUN if line.name == "podman" else programs.DOCKER_RUN).read(front)
    if not words:
        return line.unknown()
    front = [word for word in front[: -len(words)] if word.startswith("--") and word.partition("=")[0] in _CONTAINER_VARIABLES]
    assigned = _positions([*(value for name, value in options if name in _CONTAINER_VARIABLES), *front])
    if line.name == "podman" and _PODMAN_FILE.match(words[0]):
        raise Unclear(words[0])
    found = replace(parse_image(words[0]), runner=line.name, container=tuple(options), rest=tuple(words[1:]), assigned=assigned)
    image = re.sub(r"\A(?:(?:index\.|registry-1\.)?docker\.io/)?(?:library/)?", "", found.package.lower())
    opened = _has(options, "--entrypoint") or len(words) > 1 and (image in _GENERAL_IMAGES or _starts_others(words[1]))
    return replace(found, digest=line.whole.digest) if opened else found


def container_options(command: str, args: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """The options that decide what the container of a command can reach. If the command is unclear, every word that may be one of them."""
    words = [str(arg) for arg in args]
    found = analyse(command, words)
    if found.unclear is None:
        return tuple((name, value) for name, value in found.container if name in programs.CONTAINER_RIGHTS)
    words = " ".join([command, *words]).split()
    start = next((at for at, word in enumerate(words, 1) if executable(word) in _CONTAINER_TOOLS), len(words))
    options = []
    for at in range(start, len(words)):
        name, equals, value = words[at].partition("=")
        if name in programs.CONTAINER_RIGHTS:
            alone = name in programs.DOCKER_RUN.maybe or at + 1 == len(words) or words[at + 1].startswith("-")
            following = "" if alone else words[at + 1]
            options.append((name, value if equals else following))
    return tuple(options)


# -- languages --------------------------------------------------------------------------------------------


def _python(line: _Line) -> Launch:
    args = line.args
    if line.name in ("py", "pyw") and args and re.fullmatch(r"-(?:\d(?:\.\d+)?(?:-\d+)?|V:[\w./-]+)", args[0]):  # which Python
        args = args[1:]
    options, words = programs.PYTHON.read(args)
    name, value = options[-1] if options else ("", "")
    if name == "-m":
        return _module(line, value, words)
    if name == "-c" or not words or words[0] == "-":
        return line.unknown("python")
    return line.local("python", words[0], words[1:])


def _module(line: _Line, module: str, rest: list[str]) -> Launch:
    """Python looks for a module in the directory that it starts in first, and then among what its environment has."""
    if not re.fullmatch(r"[A-Za-z_][\w.]*", module):
        raise Unclear(module)
    if module in ("fastmcp", "mcp", "uv", "pipx"):
        found = line.inner([module, *rest])
        if not found.subject.startswith("command:"):
            return found
    where = absolute(line.cwd, None) if line.cwd else absolute(line.command, None) if re.search(r"[\\/]", line.command) else None
    general = module.partition(".")[0] in _GENERAL_MODULES or _is_general(module)
    return Launch(
        "python", f"path:{where}#{module}" if where else f"module:{module}", path=where, origin="local", digest=line.whole.digest if general else "", rest=tuple(rest),
    )  # fmt: skip


def _script(line: _Line, options: Options, words: list[str]) -> Launch:
    """A script for a JavaScript runtime, or the program of an installed package that starts what its arguments say."""
    installed = _INSTALLED.match(f"/{words[0]}")
    subject = f"npm:{installed['name']}".replace("\\", "/") if installed else ""
    if subject == "npm:npm" and FROM_ROOT.match(words[0]) and (own := re.search(r"[\\/](npx|npm)-cli\.js\Z", words[0])):
        return line.inner([own[1], *words[1:]])
    loads = tuple(_of(options, *_PRELOADS, *(("-r",) if line.name != "deno" else ())))  # for deno, -r is --reload
    found = replace(line.local(line.name, words[0], words[1:], fetches=line.name == "deno"), loads=loads)
    if subject not in _STARTS:
        return found
    reader = _STARTS[subject]
    inner = line.inner([reader, *words[1:]]) if reader else None
    return replace(inner, loads=(*loads, *inner.loads)) if inner and inner.subject.startswith("path:") else replace(found, digest=line.whole.digest)


def _node(line: _Line) -> Launch:
    grammar = {"tsx": programs.TSX, "ts-node": programs.TS_NODE}.get(line.name, programs.NODE)
    options, words = grammar.read(line.args)
    if line.name == "tsx" and words[:1] == ["watch"]:
        more, words = grammar.read(words[1:])
        options += more
    if _has(options, "-e", "--eval", "-p", "--print", "-pe", "--run") or not words or words[0] in ("-", "inspect"):
        return line.unknown(line.name)  # the program is the argument itself
    return _script(line.at(options, "--cwd", "--dir"), options, words)


def _bun(line: _Line) -> Launch:
    if line.args[:1] == ("x",):
        return _bunx(replace(line, args=line.args[1:]))
    options, words = programs.BUN.read(line.args)
    if words[:1] == ["run"]:
        more, words = programs.BUN.read(words[1:])
        options += more
    if _has(options, "-e", "--eval", "-p", "--print") or not words or not (_SCRIPT.search(words[0]) or re.search(r"[\\/]", words[0])):
        return line.unknown("bun")  # also for the name of a task or a tool
    return _script(line.at(options, "--cwd"), options, words)


def _deno(line: _Line) -> Launch:
    options, words = programs.DENO_RUN.read(line.args)
    if words[:1] == ["run"]:
        more, words = programs.DENO_RUN.read(words[1:])
        options += more
    target = file_path(words[0]) if words else ""
    if package := re.fullmatch(r"npm:/?((?:@[^/@]+/)?[^/@]+(?:@[^/]+)?)(?:/.*)?", target):
        return _packaged(line, "deno", parse_npm, [], [package[1], *words[1:]])
    if package := re.fullmatch(r"jsr:/?(@[\w-]+/[\w-]+)(?:@([\w.^~*<>=-]+))?(?:/.*)?", target):
        return Launch("deno", f"jsr:{package[1]}", "jsr", package[1], package[2], bool(EXACT_NPM.match(package[2] or "")), rest=tuple(words[1:]))
    if target.startswith(("npm:", "jsr:")):
        raise Unclear(target)
    return _script(line, options, [target, *words[1:]]) if _SCRIPT.search(target) or re.search(r"[\\/]", target) else line.unknown("deno")


def _java(line: _Line) -> Launch:
    options, words = programs.JAVA.read(line.args)
    for word in line.args[: len(line.args) - len(words) + 1]:
        if word.startswith("@"):  # a file with further arguments
            raise Unclear(word)
    if not words or _has(options, "-m", "--module") or not (_has(options, "-jar") or words[0].endswith(".java")):
        return line.unknown("java")
    agents = [name.partition(":")[2].partition("=")[0] for name, _ in options if name.startswith(("-javaagent:", "-agentlib:", "-agentpath:"))]
    return replace(line.local("java", words[0], words[1:]), loads=tuple(agents))


def _dotnet(line: _Line) -> Launch:
    options, words = programs.DOTNET.read(line.args)
    if words[:1] == ["run"]:
        options, words = programs.DOTNET_RUN.read(words[1:])
        project = _of(options, "--project", "--file") or [word for word in words[:1] if word.endswith(".cs")]
        return line.local("dotnet", project[-1], words) if project else line.unknown("dotnet")
    if words[:1] == ["exec"]:
        _, words = programs.DOTNET.read(words[1:])
    return line.local("dotnet", words[0], words[1:]) if words and words[0].lower().endswith((".dll", ".exe")) else line.unknown("dotnet")


def _ruby(line: _Line) -> Launch:
    options, words = programs.RUBY.read(line.args)
    if _has(options, "-e") or not words or words[0] == "-":
        return line.unknown("ruby")
    return replace(line.at(options, "-C").local("ruby", words[0], words[1:]), loads=tuple(_of(options, "-r")))


def _php(line: _Line) -> Launch:
    options, words = programs.PHP.read(line.args)
    words = [*_of(options, "-f"), *words]
    if _has(options, "-r", "-B", "-R", "-F", "-E", "-S") or not words:
        return line.unknown("php")
    loads = [re.fullmatch(r"(?is)\s*(?:auto_(?:pre|ap)pend_file|(?:zend_)?extension|opcache\.preload)\s*=\s*(.+)", value) for value in _of(options, "-d")]
    return replace(line.local("php", words[0], words[1:]), loads=tuple(load[1] for load in loads if load))


def _go(line: _Line) -> Launch:
    if line.args[:1] != ("run",):
        return line.unknown("go")
    options, words = programs.GO_RUN.read(line.args[1:])
    if not words:
        return line.unknown("go")
    target, *rest = words
    line = line.at(options, "-C")
    if re.match(r"\.|[\\/]|[A-Za-z]:[\\/]", target) or target.endswith(".go"):
        return line.local("go", target, rest)
    module = re.fullmatch(r"([\w-][\w.~-]*(?:/[\w.~-]+)*)(?:@([\w.+-]+))?", target)
    if not module:
        raise Unclear(target)
    version = module[2]  # without one, the go.mod of the directory decides
    return Launch("go", f"go:{module[1]}", "go", module[1], version, bool(re.match(r"v\d+\.\d+\.\d+", version)) if version else None, rest=tuple(rest))


def _cargo(line: _Line) -> Launch:
    if line.args[:1] not in (("run",), ("r",)):
        return line.unknown("cargo")
    options, words = programs.CARGO_RUN.read(line.args[1:])
    project = _of(options, "--manifest-path")
    if not project:
        return line.unknown("cargo")
    found = line.local("cargo", project[-1], words)
    return replace(found, subject="#".join([found.subject, *_of(options, "-p", "--package", "--bin", "--example")]))


# -- programs that serve a file, or connect to a server elsewhere ---------------------------------------------


def _mcp_run(line: _Line) -> Launch:
    if line.args[:1] != ("run",):
        return line.unknown()
    grammar = programs.FASTMCP_RUN if line.name == "fastmcp" else programs.MCP_RUN
    options, words = grammar.read(line.args[1:])
    if not words:
        return line.unknown()
    more, rest = grammar.read(words[1:])  # they may also stand behind the file
    if WEB.match(words[0]):
        return line.remote(words[0], rest)
    path = re.sub(r"(\.py):[A-Za-z_]\w*\Z", r"\1", words[0])  # "server.py:app"
    return replace(line.local(line.name, path, rest), extras=tuple(_python_extras(line, options + more)))


def _mcp_remote(line: _Line) -> Launch:
    """It takes some options out with their values, wherever they stand, and then the first word for the address."""
    words: list[str] = []
    args = iter(line.args)
    for word in args:
        if word == "--header-command":  # starts a program of its own
            raise Unclear(word)
        if word not in ("--header", "--header-file", "--instructions-file") or next(args, None) is None:
            words.append(word)
    return line.remote(words[0], words[1:]) if words else line.unknown()


def _supergateway(line: _Line) -> Launch:
    options, words = programs.SUPERGATEWAY.read(line.args)
    if words:
        raise Unclear(words[0])
    commands, addresses = _of(options, "--stdio"), _of(options, "--sse", "--streamableHttp", "--streamable-http")
    if commands or len(addresses) != 1:
        return line.unknown(shell_text=commands[0] if commands else None)
    return line.remote(addresses[0])


def _mcp_proxy(line: _Line) -> Launch:
    return line.remote(line.args[0], line.args[1:]) if line.args and WEB.match(line.args[0]) else line.unknown()


_READERS: dict[str, Callable[[_Line], Launch]] = {
    **dict.fromkeys(("sh", "bash", "zsh", "dash", "ksh", "fish"), _shell), "cmd": _cmd, "powershell": _powershell, "pwsh": _powershell, **dict.fromkeys(programs.WRAPPERS, _wrapper),
    "npx": _npm, "npm": _npm, "pnpm": _pnpm, "pnpx": _pnpm, "yarn": _yarn, "bunx": _bunx, "uv": _uv, "uvx": _uv, "pipx": _pipx, **dict.fromkeys(_CONTAINER_TOOLS, _container),
    **dict.fromkeys(("python", "pypy", "py", "pyw"), _python), **dict.fromkeys(("node", "nodejs", "tsx", "ts-node"), _node), "bun": _bun, "deno": _deno, "java": _java,
    "dotnet": _dotnet, "ruby": _ruby, "php": _php, "go": _go, "cargo": _cargo,
    "mcp": _mcp_run, "fastmcp": _mcp_run, "mcp-remote": _mcp_remote, "supergateway": _supergateway, "mcp-proxy": _mcp_proxy,
}  # fmt: skip


def for_url(url: str) -> Launch:
    return Launch("url", f"url:{normal_url(url)}", url=url)


def display_name(launch: Launch) -> str:
    """A short name for a server that has none: its host, or the last part of what it is called."""
    kind, _, rest = launch.subject.partition(":")
    if kind == "url":
        return re.sub(r":\d+\Z", "", rest.partition("://")[2].partition("/")[0]).strip("[]") or rest
    rest = rest.removeprefix(f"{launch.path}#")  # a program or module of a project
    return re.split(r"[\\/]", rest.rstrip("\\/"))[-1] or rest
