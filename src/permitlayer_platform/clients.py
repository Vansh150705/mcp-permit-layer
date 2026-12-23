"""Where MCP clients keep their server lists, and how to read them.

One ``Client`` entry per product: its files for the current user, its file
names inside a project, and where the server table sits in them. A new client
is a new entry. Values that may be secrets are described, never kept.
"""

from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from permitlayer_platform import jsonc
from permitlayer_platform.redact import describe_value

MAX_FILE = 8 * 1024 * 1024
MAX_SERVERS = 500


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
    """One server entry with its real values. Lives in memory only."""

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

    def shapes(self, pairs: tuple[tuple[str, str], ...]) -> dict[str, dict[str, Any]]:
        return {name: describe_value(name, value).as_dict() for name, value in pairs}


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


def client_for(path: Path, places: Places) -> Client | None:
    """The client that reads *path*, by location first and by project file name second."""
    for client, known in known_files(places):
        if _same(path, known):
            return client
    for client, directory, name in known_trees(places):
        if path.name == name and _within(path, directory):
            return client
    parts = path.as_posix().lower()
    best = [(len(name), client) for client in CLIENTS for name in client.project if parts.endswith("/" + name.lower())]
    return max(best, key=lambda pair: pair[0])[1] if best else None


def _same(a: Path, b: Path) -> bool:
    return os.path.normcase(a) == os.path.normcase(b)


def _within(path: Path, directory: Path) -> bool:
    return os.path.normcase(path).startswith(os.path.normcase(directory) + os.sep)


def find_in_tree(root: Path, *, names: set[str] | None = None, max_depth: int = 6, max_entries: int = 50_000) -> Iterator[Path]:
    """Client configuration files below *root*. Bounded, and links are not followed."""
    relative = sorted({name for client in CLIENTS for name in client.project})
    seen = 0
    pending = [(root, 0)]
    while pending:
        directory, depth = pending.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            seen += 1
            if seen > max_entries:
                return
            if names and entry.name in names and entry.is_file(follow_symlinks=False):
                yield Path(entry.path)
            if entry.is_dir(follow_symlinks=False) and entry.name not in SKIP_DIRECTORIES and depth < max_depth:
                pending.append((Path(entry.path), depth + 1))
        if names is None:
            for name in relative:
                candidate = directory / name
                if candidate.is_file() and not candidate.is_symlink():
                    yield candidate


# -- parsing -------------------------------------------------------------------------------------


def parse(client: Client, text: str, *, suffix: str = ".json") -> Parsed:
    """Read one configuration document. Raises ValueError when it cannot be read at all."""
    document = tomllib.loads(text) if suffix == ".toml" else jsonc.loads(text)
    result = Parsed()
    if not isinstance(document, dict):
        raise ValueError("the document is not an object")
    for path in client.settings:
        value = document.get(".".join(path), _dig(document, path))
        if value is not None:
            result.settings[".".join(path)] = value
    for path in client.keys:
        table = _dig(document, path)
        if isinstance(table, dict):
            _entries(table, None, result)
            break
        if table is not None:
            result.problems.append(f"{'.'.join(path)} is not an object")
    if client.nested:
        projects = document.get(client.nested[0])
        for project, content in projects.items() if isinstance(projects, dict) else ():
            table = content.get(client.nested[1]) if isinstance(content, dict) else None
            if isinstance(table, dict):
                _entries(table, project, result)
    return result


def _dig(value: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _entries(table: dict[str, Any], project: str | None, result: Parsed) -> None:
    for name, entry in table.items():
        if len(result.servers) >= MAX_SERVERS:
            result.problems.append(f"only the first {MAX_SERVERS} servers were read")
            return
        if not isinstance(entry, dict):
            result.problems.append(f"{name}: not an object")
            continue
        try:
            result.servers.append(_entry(str(name)[:200], entry, project))
        except ValueError as exc:
            result.problems.append(f"{name}: {exc}")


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


_OPTIONS = ("autoApprove", "alwaysAllow", "trust", "includeTools", "excludeTools", "tools", "disabledTools", "allowedTools", "enabled_tools", "disabled_tools", "oauth", "envFile")


def _entry(name: str, entry: dict[str, Any], project: str | None) -> RawServer:
    command, args = entry.get("command"), _strings(entry.get("args"), "args")
    env = entry.get("env", entry.get("environment"))
    if isinstance(command, dict):  # Zed: {"command": {"path": …, "args": […], "env": {…}}}
        args, env, command = _strings(command.get("args"), "args"), command.get("env", env), command.get("path")
    if isinstance(command, list):  # OpenCode: {"command": ["npx", "-y", "x"]}
        parts = _strings(command, "command")
        if not parts:
            raise ValueError("the command is empty")
        command, args = parts[0], (*parts[1:], *args)
    url = next((entry[k] for k in ("url", "serverUrl", "httpUrl", "uri", "endpoint") if isinstance(entry.get(k), str) and entry[k]), None)
    enabled = entry.get("disabled") is not True and entry.get("enabled") is not False
    options = tuple((k, entry[k]) for k in _OPTIONS if k in entry)
    if isinstance(command, str) and command.strip():
        cwd = entry.get("cwd")
        return RawServer(name, "stdio", command, args, _pairs(env, "env"), cwd if isinstance(cwd, str) else None, None, (), enabled, project, options)
    if url:
        kind = str(entry.get("type", entry.get("transport", ""))).lower()
        headers = _pairs(entry.get("headers", entry.get("http_headers")), "headers")
        variable = entry.get("bearer_token_env_var")
        if isinstance(variable, str) and variable:  # Codex names the variable instead of a header
            headers += (("Authorization", "Bearer ${" + variable + "}"),)
        headers += tuple((k, "${" + v + "}") for k, v in _pairs(entry.get("env_http_headers"), "env_http_headers"))
        old = kind == "sse" or (not kind and "httpUrl" not in entry and url.rstrip("/").endswith("/sse"))
        return RawServer(name, "sse" if old else "http", None, (), (), None, url, headers, enabled, project, options)
    raise ValueError("neither a command nor a URL")
