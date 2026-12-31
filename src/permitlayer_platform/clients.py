"""Where MCP clients keep their server lists, and how to read them.

One ``Client`` entry per product: its files for the current user, its file
names inside a project, and where the server table sits in them. A new client
is a new entry. Values that may be secrets are described, never kept.
"""

from __future__ import annotations

import math
import os
import re
import sys
import tomllib
import urllib.parse
from collections import deque
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from permitlayer_platform import jsonc
from permitlayer_platform.commands import absolute
from permitlayer_platform.redact import describe_value, redact, storable

MAX_FILE = 8 * 1024 * 1024
MAX_TOML = 1024 * 1024
MAX_SERVERS = 500
MAX_TEXT = 128 * 1024  # Linux hands no longer argument or variable to a program
MAX_ENTRIES = 50_000  # names looked at in one search
_NAMES_FOR_ROOT = {
    "project": re.compile(r"\$\{(?:workspaceFolder|workspaceRoot|CLAUDE_PROJECT_DIR)\}"),
    "plugin": re.compile(r"\$\{CLAUDE_PLUGIN_ROOT\}"),
}


@dataclass(frozen=True)
class Places:
    """The directories that client locations are built from. Tests use their own."""

    home: Path
    config: Path  # %APPDATA%, ~/Library/Application Support or $XDG_CONFIG_HOME
    platform: str = sys.platform

    @classmethod
    def current(cls, env: Mapping[str, str] | None = None) -> "Places":
        env = os.environ if env is None else env
        home = Path.home()
        if sys.platform == "win32":
            config = Path(env.get("APPDATA") or home / "AppData" / "Roaming")
        elif sys.platform == "darwin":
            config = home / "Library" / "Application Support"
        else:
            config = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
        return cls(home, config)


@dataclass(frozen=True)
class RawServer:
    """One server entry with its real values. Lives in memory only.

    Raises ValueError for an entry that could be neither stored nor started, so
    that nothing further on has to expect one.
    """

    name: str
    transport: str  # "stdio", "http" or "sse"
    command: str | None = None
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    cwd: str | None = None
    url: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    enabled: bool = True
    project: str | None = None  # for clients that keep project entries in a user file
    options: tuple[tuple[str, Any], ...] = ()  # client-specific switches that matter: auto-approval, trust, tool filters
    scope: str = "user"  # or "project", "plugin", "manual"
    root: str | None = None  # the directory of that project or plugin

    def __post_init__(self) -> None:
        if len(self.name) > 200 or redact(self.name) != self.name:
            raise ValueError("its name is too long, or holds a credential or a character that cannot be stored")
        for text in (self.name, self.command, *self.args, self.cwd, self.url, self.project, self.root, *(t for pair in (*self.env, *self.headers) for t in pair)):
            if text and len(text) > MAX_TEXT:
                raise ValueError(f"a value is longer than {MAX_TEXT} characters")
            if text and ("\0" in text or storable(text) != text):
                raise ValueError("a value holds a character that no program can be given")
        try:
            urllib.parse.urlsplit(self.url or "")
        except ValueError:
            raise ValueError("the address is not a URL") from None  # the original message repeats the address, with any password in it

    def placed(self) -> "RawServer":
        """The entry as its client starts it: with the name for its directory filled in and, if it belongs to a project, in that project.

        A plugin is started in whatever project is open, which nobody knows here.
        """
        if not self.root:
            return self
        root, names = self.root, _NAMES_FOR_ROOT[self.scope]

        def fill(text: str) -> str:
            return names.sub(lambda _: root, text)

        cwd = fill(self.cwd) if self.cwd else None
        if self.scope == "project" and self.command:
            cwd = absolute(cwd, root) if cwd else root
        return replace(
            self, command=fill(self.command) if self.command else None, args=tuple(map(fill, self.args)), cwd=cwd,
            env=tuple((name, fill(value)) for name, value in self.env), headers=tuple((name, fill(value)) for name, value in self.headers),
        )  # fmt: skip

    def shapes(self, pairs: tuple[tuple[str, str], ...]) -> dict[str, dict[str, Any]]:
        return {redact(name): describe_value(name, value).as_dict() for name, value in pairs}


@dataclass
class Parsed:
    servers: list[RawServer] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)  # file-wide switches that matter
    problems: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Client:
    id: str
    name: str
    user: Callable[[Places], list[Path]]
    project: tuple[str, ...] = ()
    keys: tuple[tuple[str, ...], ...] = (("mcpServers",),)  # paths to the server table; the first one present is used
    trees: Callable[[Places], list[tuple[Path, str]]] = lambda _: []  # (directory, file name) searched to a small depth
    settings: tuple[tuple[str, ...], ...] = ()  # file-wide switches to keep
    nested: tuple[str, str] | None = None  # ("projects", "mcpServers"): entries per project in a user file


def _code(places: Places, *products: str) -> list[Path]:
    base = places.config
    return [base / product / "User" for product in products]


_VSCODE = ("Code", "Code - Insiders", "VSCodium")

CLIENTS: tuple[Client, ...] = (
    Client("claude-desktop", "Claude Desktop", lambda p: [p.config / "Claude" / "claude_desktop_config.json"]),
    Client(
        "claude-code", "Claude Code",
        lambda p: [p.home / ".claude.json", p.home / ".claude" / "settings.json", _managed(p)],
        project=(".mcp.json", ".claude/settings.json", ".claude/settings.local.json"),
        trees=lambda p: [(p.home / ".claude" / "plugins" / "cache", ".mcp.json")],
        settings=(("enableAllProjectMcpServers",), ("enabledMcpjsonServers",), ("permissions", "allow"), ("permissions", "defaultMode")),
        nested=("projects", "mcpServers"),
    ),
    Client("cursor", "Cursor", lambda p: [p.home / ".cursor" / "mcp.json"], project=(".cursor/mcp.json",)),
    Client(
        "vscode", "VS Code",
        lambda p: [d / f for d in _code(p, *_VSCODE) for f in ("mcp.json", "settings.json")] + [p.home / ".vscode" / "mcp.json"],
        project=(".vscode/mcp.json", ".vscode/settings.json"),
        keys=(("servers",), ("mcp", "servers"), ("mcpServers",)),
        settings=(("chat.tools.autoApprove",), ("chat.tools.global.autoApprove",), ("chat.mcp.autostart",)),
    ),
    Client("copilot-cli", "GitHub Copilot CLI", lambda p: [p.home / ".copilot" / "mcp-config.json"], keys=(("mcpServers",), ("servers",))),
    Client("windsurf", "Windsurf", lambda p: [p.home / ".codeium" / "windsurf" / "mcp_config.json"]),
    Client("gemini-cli", "Gemini CLI", lambda p: [p.home / ".gemini" / "settings.json"], project=(".gemini/settings.json",)),
    Client("antigravity", "Antigravity", lambda p: [p.home / ".gemini" / "antigravity" / "mcp_config.json"]),
    Client("kiro", "Kiro", lambda p: [p.home / ".kiro" / "settings" / "mcp.json"], project=(".kiro/settings/mcp.json",)),
    Client(
        "amazon-q", "Amazon Q Developer",
        lambda p: [p.home / ".aws" / "amazonq" / f for f in ("mcp.json", "agents/default.json", "agents/mcp.json")],
        project=(".amazonq/mcp.json", ".amazonq/default.json"),
    ),
    Client(
        "cline", "Cline",
        lambda p: [d / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json" for d in _code(p, *_VSCODE)],
    ),
    Client(
        "roo-code", "Roo Code",
        lambda p: [d / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json" for d in _code(p, *_VSCODE)],
        project=(".roo/mcp.json",),
    ),
    Client("codex", "Codex CLI", lambda p: [p.home / ".codex" / "config.toml"], project=(".codex/config.toml",), keys=(("mcp_servers",),)),
    Client(
        "opencode", "OpenCode",
        lambda p: [p.home / ".config" / "opencode" / f for f in ("opencode.json", "opencode.jsonc")],
        project=("opencode.json", "opencode.jsonc"), keys=(("mcp",),),
    ),
    Client(
        "zed", "Zed", lambda p: [(p.config / "Zed" if p.platform == "win32" else p.home / ".config" / "zed") / "settings.json"],
        project=(".zed/settings.json",), keys=(("context_servers",),),
    ),
    Client("lm-studio", "LM Studio", lambda p: [p.home / ".lmstudio" / "mcp.json"]),
    Client("generic", "MCP configuration file", lambda p: [], project=("mcp.json", "mcp_config.json"), keys=(("mcpServers",), ("servers",), ("mcp", "servers"))),
)  # fmt: skip
BY_ID = {client.id: client for client in CLIENTS}
SKIP_DIRECTORIES = {"node_modules", ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "dist", "build", "target", ".tox", ".mypy_cache", "site-packages"}


def _managed(p: Places) -> Path:
    if p.platform == "win32":
        return Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "ClaudeCode" / "managed-mcp.json"
    return Path("/Library/Application Support/ClaudeCode/managed-mcp.json" if p.platform == "darwin" else "/etc/claude-code/managed-mcp.json")


def known_files(places: Places) -> list[tuple[Client, Path]]:
    """Every file a known client would read for this user. Building the list touches no disk."""
    return [(client, path) for client in CLIENTS for path in client.user(places)]


def known_trees(places: Places) -> list[tuple[Client, Path, str]]:
    return [(client, directory, name) for client in CLIENTS for directory, name in client.trees(places)]


@dataclass(frozen=True)
class Place:
    """Whose file it is, and what its entries belong to."""

    client: Client
    scope: str  # "user", "project" or "plugin"
    root: str | None = None  # the directory of that project or plugin


def place_of(path: Path, places: Places) -> Place | None:
    """The client that reads *path*, by location first and by project file name second."""
    if client := next((c for c, known in known_files(places) if os.path.normcase(path) == os.path.normcase(known)), None):
        return Place(client, "user")
    for client, directory, name in known_trees(places):
        if path.name == name and os.path.normcase(path).startswith(os.path.normcase(directory) + os.sep):
            return Place(client, "plugin", str(path.parent))
    parts = path.as_posix().lower()
    matches = [(name, client) for client in CLIENTS for name in client.project if parts.endswith("/" + name.lower())]
    if not matches:
        return None
    name, client = max(matches, key=lambda match: len(match[0]))
    return Place(client, "project", str(path.parents[name.count("/")]))


def find_in_tree(root: Path, *, names: set[str] | None = None, max_depth: int = 6, left_out: list[str] | None = None) -> Iterator[Path]:
    """Client configuration files below *root*, level by level. Bounded, and no link is followed. *left_out* receives what could not be searched."""
    left_out = [] if left_out is None else left_out
    wanted = [tuple(name.split("/")) for name in sorted(names or {name for client in CLIENTS for name in client.project})]
    seen = 0
    pending = deque([(root, 0)])
    while pending:
        directory, depth = pending.popleft()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            left_out.append(f"{directory}: {exc.strerror}")
            continue
        seen += len(entries)
        if seen > MAX_ENTRIES:
            left_out.append(f"{root}: it holds more than {MAX_ENTRIES} files and directories, and the search ended at {directory}")
            return
        pending += [
            (Path(entry.path), depth + 1) for entry in entries
            if depth < max_depth and entry.is_dir(follow_symlinks=False) and not entry.is_junction() and entry.name not in SKIP_DIRECTORIES
        ]  # fmt: skip
        present = {entry.name.casefold() for entry in entries}  # some file systems find "mcp.json" under "MCP.JSON" too, and so do the clients on them
        for name in wanted:
            if name[0].casefold() in present:
                steps = [directory.joinpath(*name[: n + 1]) for n in range(len(name))]
                if not any(step.is_symlink() or step.is_junction() for step in steps) and steps[-1].is_file():
                    yield steps[-1]


# -- parsing -------------------------------------------------------------------------------------


_KEY_CHAIN = re.compile(r"""(?<![\w\\-])(?:(?:[\w-]++|"(?:[^"\\\n]|\\.)*+"|'[^'\n]*+')[ \t]*+\.[ \t]*+)++""")


def _toml(text: str) -> dict[str, Any]:
    # The time tomllib needs for one key grows with the square of the dots in it: 2 s for 12 000, and 1 MiB has room for 500 000.
    if len(text) > MAX_TOML or any(match[0].count(".") > 100 for match in _KEY_CHAIN.finditer(text)):
        raise ValueError("too large, or a key has too many parts")
    try:
        return tomllib.loads(text)
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc


def parse(client: Client, text: str, *, suffix: str = ".json", place: Place | None = None) -> Parsed:
    """Read one configuration document. *place* says what it belongs to. Raises ValueError when it cannot be read at all."""
    document = _toml(text) if suffix == ".toml" else jsonc.loads(text)
    result = Parsed()
    if not isinstance(document, dict):
        raise ValueError("the document is not an object")
    for path in client.settings:
        value = document.get(".".join(path), _dig(document, path))
        if value is not None:
            result.settings[".".join(path)] = _plain(value)
    entries: list[tuple[str | None, str, Any]] = []
    for path in client.keys:
        table = _dig(document, path)
        if isinstance(table, dict):
            entries += [(None, name, entry) for name, entry in table.items()]
            break
        if table is not None:
            result.problems.append(f"{'.'.join(path)} is not an object")
    projects = document.get(client.nested[0]) if client.nested else None
    for project, content in projects.items() if isinstance(projects, dict) else ():
        table = content.get(client.nested[1]) if isinstance(content, dict) else None
        entries += [(project, name, entry) for name, entry in table.items()] if isinstance(table, dict) else []
    if len(entries) > MAX_SERVERS:
        result.problems.append(f"only the first {MAX_SERVERS} of {len(entries)} entries were read")
    for project, name, entry in entries[:MAX_SERVERS]:
        shown = redact(name[:20_000])[:200]  # cut after redacting, so that no part of a credential is left
        belongs = {"scope": "project", "root": project} if project else {"scope": place.scope, "root": place.root} if place else {}
        try:
            if project == "":
                raise ValueError("it belongs to a project without a name")
            server = _entry(name, entry, project=project, **belongs)
            server.placed()  # what it grows to is held to the same limits
            result.servers.append(server)
        except ValueError as exc:
            result.problems.append(f"{shown}: {exc}")
            continue
        ways = {key: str(entry[key]) for key in ("command", *_ADDRESSES) if entry.get(key)}
        if len(set(ways.values())) > 1:
            result.problems.append(f"{shown}: it has {' and '.join(ways)}, and clients differ in which one they use")
    return result


def _dig(value: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _plain(value: Any, depth: int = 0) -> Any:
    """A setting as it can be stored. TOML also has dates, infinite numbers and integers of any size."""
    if isinstance(value, dict) and depth < 16:
        return {storable(key): _plain(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list) and depth < 16:
        return [_plain(item, depth + 1) for item in value]
    if isinstance(value, str):
        return storable(value)
    if value is None or isinstance(value, bool) or (isinstance(value, int) and abs(value) < 2**63) or (isinstance(value, float) and math.isfinite(value)):
        return value
    return hex(value) if isinstance(value, int) else "nested too deeply" if isinstance(value, (dict, list)) else str(value)


def _strings(value: Any, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, (str, int, float)) for v in value):
        raise ValueError(f"{what} is not a list of strings")
    return tuple(str(v) for v in value)


def _pairs(value: Any, what: str) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    if not isinstance(value, dict):
        raise ValueError(f"{what} is not an object")
    return tuple((str(k), "" if v is None else str(v)) for k, v in value.items())


_ADDRESSES = ("url", "serverUrl", "httpUrl", "uri", "endpoint")
_OPTIONS = ("autoApprove", "alwaysAllow", "trust", "includeTools", "excludeTools", "tools", "disabledTools", "allowedTools", "enabled_tools", "disabled_tools", "oauth", "envFile")


def _entry(name: str, entry: Any, **belongs: Any) -> RawServer:
    if not isinstance(entry, dict):
        raise ValueError("not an object")
    command, args = entry.get("command"), _strings(entry.get("args"), "args")
    env = entry.get("env", entry.get("environment"))
    if isinstance(command, dict):  # Zed: {"command": {"path": …, "args": […], "env": {…}}}
        args, env, command = _strings(command.get("args"), "args"), command.get("env", env), command.get("path")
    if isinstance(command, list):  # OpenCode: {"command": ["npx", "-y", "x"]}
        parts = _strings(command, "command")
        if not parts:
            raise ValueError("the command is empty")
        command, args = parts[0], (*parts[1:], *args)
    url = next((entry[k] for k in _ADDRESSES if isinstance(entry.get(k), str) and entry[k]), None)
    enabled = entry.get("disabled") is not True and entry.get("enabled") is not False
    options = tuple((k, _plain(entry[k])) for k in _OPTIONS if k in entry)
    if isinstance(command, str) and command.strip():
        cwd = entry.get("cwd")
        cwd = cwd if isinstance(cwd, str) else None
        return RawServer(name, "stdio", command, args, _pairs(env, "env"), cwd, enabled=enabled, options=options, **belongs)
    if url:
        kind = str(entry.get("type", entry.get("transport", ""))).lower()
        headers = _pairs(entry.get("headers", entry.get("http_headers")), "headers")
        variable = entry.get("bearer_token_env_var")
        if isinstance(variable, str) and variable:  # Codex names the variable instead of a header
            headers += (("Authorization", "Bearer ${" + variable + "}"),)
        headers += tuple((k, "${" + v + "}") for k, v in _pairs(entry.get("env_http_headers"), "env_http_headers"))
        old = kind == "sse" or (not kind and "httpUrl" not in entry and url.rstrip("/").endswith("/sse"))
        return RawServer(name, "sse" if old else "http", url=url, headers=headers, enabled=enabled, options=options, **belongs)
    raise ValueError("neither a command nor a URL")
