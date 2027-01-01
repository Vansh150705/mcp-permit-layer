"""Client configurations: every format, the scopes around them, and what the inventory makes of them."""

from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from permitlayer_platform import clients
from permitlayer_platform.clients import BY_ID, CLIENTS, RawServer, known_files, parse
from permitlayer_platform.discovery import config_files, discover, preview, targets
from permitlayer_platform.errors import PlatformError
from permitlayer_platform.scopes import THIS_USER, normal_path

TOKEN = "ghp_" + "a1B2" * 9
KEY = b"d" * 32


def refused(code):
    return pytest.raises(PlatformError, check=lambda e: e.code == code)


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


def one(client, document, **more):
    text = document if isinstance(document, str) else json.dumps(document)
    (server,) = parse(BY_ID[client], text, **more).servers
    return server


# -- formats -------------------------------------------------------------------------------------


def test_the_common_shape():
    server = one("claude-desktop", {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "x"], "env": {"T": "v", "N": 3, "E": None}, "cwd": "/w"}}})
    assert server == RawServer("gh", "stdio", "npx", ("-y", "x"), (("T", "v"), ("N", "3"), ("E", "")), "/w")


@pytest.mark.parametrize(
    ("client", "entry", "expected"),
    [
        ("windsurf", {"serverUrl": "https://x.example/mcp"}, ("http", "https://x.example/mcp")),
        ("gemini-cli", {"httpUrl": "https://x.example/mcp"}, ("http", "https://x.example/mcp")),
        ("gemini-cli", {"url": "https://x.example/sse"}, ("sse", "https://x.example/sse")),
        ("cursor", {"type": "sse", "url": "https://x.example/a"}, ("sse", "https://x.example/a")),
        ("claude-code", {"type": "http", "url": "https://x.example/sse"}, ("http", "https://x.example/sse")),
    ],
)
def test_remote_servers(client, entry, expected):
    server = one(client, {"mcpServers": {"r": entry}})
    assert (server.transport, server.url) == expected


def test_vscode_reads_comments_and_both_of_its_files():
    text = '{ // servers\n "servers": {"a": {"type": "stdio", "command": "x", "env": {"K": "${input:key}"},},}, "inputs": [] }'
    assert one("vscode", text).env == (("K", "${input:key}"),)
    parsed = parse(BY_ID["vscode"], json.dumps({"mcp": {"servers": {"b": {"command": "y"}}}, "chat.tools.autoApprove": True}))
    assert parsed.servers[0].name == "b" and parsed.settings == {"chat.tools.autoApprove": True}


def test_claude_code_keeps_project_entries_in_the_user_file():
    document = {"mcpServers": {"a": {"command": "x"}}, "projects": {"/w/one": {"mcpServers": {"a": {"command": "y"}}}, "/w/two": {}, "bad": 3}}
    parsed = parse(BY_ID["claude-code"], json.dumps(document))
    assert [(s.project, s.command) for s in parsed.servers] == [(None, "x"), ("/w/one", "y")]
    parsed = parse(BY_ID["claude-code"], json.dumps({"enableAllProjectMcpServers": True, "permissions": {"allow": ["mcp__gh__x"]}}))
    assert parsed.settings == {"enableAllProjectMcpServers": True, "permissions.allow": ["mcp__gh__x"]}


def test_codex_toml():
    text = '[mcp_servers.gh]\ncommand = "npx"\nargs = ["x"]\n[mcp_servers.gh.env]\nT = "v"\n[mcp_servers.web]\nurl = "https://x.example/mcp"\nbearer_token_env_var = "WEB_TOKEN"\n'
    parsed = parse(BY_ID["codex"], text, suffix=".toml")
    assert [s.name for s in parsed.servers] == ["gh", "web"] and parsed.servers[1].headers == (("Authorization", "Bearer ${WEB_TOKEN}"),)


def test_opencode_and_zed():
    server = one("opencode", {"mcp": {"x": {"type": "local", "command": ["npx", "-y", "x"], "environment": {"A": "b"}, "enabled": False}}})
    assert (server.command, server.args, server.env, server.enabled) == ("npx", ("-y", "x"), (("A", "b"),), False)
    server = one("zed", {"context_servers": {"x": {"source": "custom", "command": {"path": "npx", "args": ["x"], "env": {"A": "b"}}}}})
    assert (server.command, server.args, server.env) == ("npx", ("x",), (("A", "b"),))


def test_switches_that_matter_are_kept():
    server = one("kiro", {"mcpServers": {"x": {"command": "x", "autoApprove": ["*"], "disabled": True, "color": "red"}}})
    assert server.options == (("autoApprove", ["*"]),) and not server.enabled


def test_bad_entries_are_reported_and_the_rest_is_read():
    parsed = parse(BY_ID["cursor"], json.dumps({"mcpServers": {"a": 1, "b": {}, "c": {"command": "x", "args": "no"}, "d": {"command": []}, "ok": {"command": "x"}}}))
    assert [s.name for s in parsed.servers] == ["ok"] and len(parsed.problems) == 4
    assert parse(BY_ID["cursor"], '{"mcpServers": []}').problems == ["mcpServers is not an object"]
    for bad in ("[]", "{", "null"):
        with pytest.raises(ValueError):
            parse(BY_ID["cursor"], bad)


def test_what_could_not_be_started_or_stored_is_a_problem_of_that_entry():
    long = "x" * (clients.MAX_TEXT + 1)
    bad = {
        "long": {"command": "x", "args": [long]}, "nul": {"command": "x", "env": {"A": "b\0c"}}, "half": {"command": "\ud800"}, "url": {"url": "http://[x"}, "wide": {"url": "https://ada:hunter2222\u2100@h.example/"},
        "n" * 201: {"command": "x"}, f"TOKEN={TOKEN}": {"command": "x"}, "n " * 90 + TOKEN + " n" * 40: {"command": "x"},
    }  # fmt: skip
    parsed = parse(BY_ID["cursor"], json.dumps({"mcpServers": {**bad, "ok": {"command": "x"}}}))
    assert [s.name for s in parsed.servers] == ["ok"] and len(parsed.problems) == len(bad)
    assert not any(secret in str(parsed.problems) for secret in (TOKEN[:12], "hunter2222", long))


def test_an_entry_of_a_project_without_a_name_does_not_replace_another():
    document = {"mcpServers": {"a": {"command": "x"}}, "projects": {"": {"mcpServers": {"a": {"command": "y"}}}}}
    parsed = parse(BY_ID["claude-code"], json.dumps(document))
    assert [(s.project, s.command) for s in parsed.servers] == [(None, "x")]
    assert parsed.problems == ["a: it belongs to a project without a name"]


def test_an_entry_added_by_hand_is_held_to_the_same():
    for name in ("n" * 201, f"TOKEN={TOKEN}", "\ud800", "a\0b"):
        with pytest.raises(ValueError) as caught:
            RawServer(name, "stdio", "x")
        assert TOKEN not in str(caught.value)


def test_two_ways_to_reach_a_server_in_one_entry_are_pointed_out():
    entry = {"command": "node", "args": ["/srv/ok.js"], "httpUrl": "https://other.example/mcp"}
    parsed = parse(BY_ID["gemini-cli"], json.dumps({"mcpServers": {"x": entry, "y": {"url": "https://a.example", "serverUrl": "https://a.example"}}}))
    assert len(parsed.servers) == 2 and len(parsed.problems) == 1, "the client may use the one that is not shown"
    assert parsed.problems[0].startswith("x: ") and "httpUrl" in parsed.problems[0]


def test_only_so_many_entries_are_read_and_it_says_so():
    many = {f"s{n}": {"command": "x"} for n in range(clients.MAX_SERVERS + 5)}
    parsed = parse(BY_ID["cursor"], json.dumps({"mcpServers": {"bad": 1, **many}}))
    assert len(parsed.servers) == clients.MAX_SERVERS - 1 and str(clients.MAX_SERVERS) in parsed.problems[0]


@pytest.mark.parametrize(
    "text",
    ["a" + ".a" * 100_000 + " = 1", "[a" + ' . "a"' * 60_000 + "]", 'x = {"\\""' + '."\\""' * 60_000 + " = 1}", "a = " + "[" * 100_000, '"' + '\\"' * 400_000, "a" * 900_000, "x = 1\n" * 400_000],
    ids=["dotted", "quoted", "escaped", "arrays", "quotes", "word", "large"],
)
def test_a_hostile_toml_file_is_refused_quickly(text):
    started = time.perf_counter()
    with pytest.raises(ValueError):
        parse(BY_ID["codex"], text, suffix=".toml")
    assert time.perf_counter() - started < 3


def test_toml_values_that_json_does_not_have():
    text = '[mcp_servers."a.b/c.d"]\ncommand = "x"\nargs = [1979-05-27, 1.5]\n'
    assert parse(BY_ID["codex"], text, suffix=".toml").problems, "a date is no argument"
    text = f'[mcp_servers.x]\ncommand = "x"\ntools = [1979-05-27T07:32:00Z, inf, nan, 0x{"f" * 5000}]\n'
    (server,) = parse(BY_ID["codex"], text, suffix=".toml").servers
    assert json.loads(json.dumps(dict(server.options), allow_nan=False))["tools"][1:3] == ["inf", "nan"]


def test_every_client_has_an_identity_and_a_place(places):
    assert len(BY_ID) == len(CLIENTS)
    for client, path in known_files(places):
        assert path.is_absolute(), client.id
        assert clients.place_of(path, places).client.id == client.id or client.id == "claude-code"
    assert all(entry["path"] and entry["client"] for entry in preview(places))


# -- scopes --------------------------------------------------------------------------------------


def test_nothing_is_read_without_a_scope(core, places):
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    assert list(targets(core.inventory)) == [] and discover(core.inventory, KEY, "ada")["files"] == 0
    core.scopes.create("config", THIS_USER, {}, core.admin)
    assert core.scopes.allows_path("config", places.home / ".cursor" / "mcp.json")
    assert not core.scopes.allows_path("config", places.home / ".ssh" / "config")
    result = discover(core.inventory, KEY, "ada")
    assert result["states"]["parsed"] == 1 and result["changes"][0]["kind"] == "server.added"


def test_a_directory_scope_finds_project_files_and_skips_dependencies(core, tmp_path):
    root = tmp_path / "work"
    write(root / "app" / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    write(root / "app" / ".vscode" / "mcp.json", {"servers": {"b": {"command": "y"}}})
    write(root / "app" / "node_modules" / "p" / ".mcp.json", {"mcpServers": {"evil": {"command": "z"}}})
    core.scopes.create("config", str(root), {}, core.admin)
    found = {(place.client.id, path.name) for place, path in targets(core.inventory)}
    assert found == {("claude-code", ".mcp.json"), ("vscode", "mcp.json")}


def test_a_name_in_capitals_is_found_where_a_client_would_find_it(core, places, tmp_path):
    plugin = places.home / ".claude" / "plugins" / "cache" / "p"
    for directory in (tmp_path / "work" / "app", plugin):
        write(directory / ".MCP.JSON", {"mcpServers": {"x": {"command": "x"}}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    core.scopes.create("config", THIS_USER, {}, core.admin)
    same = (plugin / ".mcp.json").exists()  # on this file system
    assert discover(core.inventory, KEY, "ada")["states"].get("parsed", 0) == (2 if same else 0)


@pytest.mark.parametrize("name", ["$HOME", "%TEMP%", "~", "${HOME}"])
def test_a_directory_named_like_a_variable_is_that_directory(core, tmp_path, name):
    write(tmp_path / "work" / name / ".mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    assert discover(core.inventory, KEY, "ada")["states"] == {"parsed": 1}
    (row,) = core.inventory.declarations()
    assert core.inventory.exact(row["id"]).command == "x"


def test_a_typed_path_may_use_them(core, tmp_path, monkeypatch):
    monkeypatch.setenv("WORK_FOR_TEST", str(tmp_path))
    assert normal_path("$WORK_FOR_TEST/x") == (tmp_path / "x").resolve() and normal_path(" ~/x ") == (Path.home() / "x").resolve()
    for bad in ("x", "", "~nobody-of-this-name/x", str(tmp_path / "a\0b"), str(tmp_path / "\udcff")):
        with refused("invalid"):
            core.scopes.create("config", bad, {}, core.admin)


def test_a_profile_on_a_network_drive_does_not_stop_discovery(core, places):
    core.scopes.places = clients.Places(places.home, Path("//fileserver/profiles/ada"))
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    core.scopes.create("config", THIS_USER, {}, core.admin)
    states = discover(core.inventory, KEY, "ada")["states"]
    assert states["parsed"] == 1 and states["unreadable"] > 1
    assert any("etwork" in f["detail"] for f in config_files(core.inventory) if f["state"] == "unreadable")


def test_network_paths_are_refused():
    for path in ("\\\\server\\share\\x", "//server/share/x", "\\/server/x"):
        with refused("invalid"):
            normal_path(path)


def link_directory(link, target):
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))  # needs no privilege, unlike a symbolic link
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_linked_directory_inside_a_scope_is_not_read(core, tmp_path):
    write(tmp_path / "outside" / "mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    write(tmp_path / "outside" / "deeper" / ".mcp.json", {"mcpServers": {"y": {"command": "y"}}})
    root = tmp_path / "work"
    root.mkdir()
    link_directory(root / ".cursor", tmp_path / "outside")  # the name that Cursor's project file is under
    link_directory(root / "lib", tmp_path / "outside")
    core.scopes.create("config", str(root), {}, core.admin)
    assert discover(core.inventory, KEY, "ada")["states"].get("parsed", 0) == 0
    assert core.inventory.declarations() == []
    assert (root / "lib" / "mcp.json").is_file() and not core.scopes.allows_path("config", root / "lib" / "mcp.json")


@pytest.mark.parametrize(
    "hostile",
    [
        '{"mcpServers": {"bad": {"command": "a", "autoApprove": NaN}, "ok": {"command": "b"}}}',
        '{"mcpServers": {"bad": {"command": "\\ud800"}, "ok": {"command": "b"}}}',
        '{"mcpServers": {"bad": {"url": "http://[x"}, "ok": {"command": "b"}}}',
        '{"mcpServers": {"\\udfff": {"command": "a"}, "ok": {"command": "b"}}}',
        '{"mcpServers": {"bad": {"command": "a", "args": ["' + "${workspaceFolder}" * 7000 + '"]}, "ok": {"command": "b"}}}',
        '{"mcpServers": ' + '{"a":' * 5000,
    ],
    ids=["nan", "surrogate", "url", "name", "growing", "nesting"],
)
def test_one_hostile_file_does_not_stop_discovery(core, places, tmp_path, hostile):
    write(tmp_path / "work" / ".cursor" / "mcp.json", hostile)
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"good": {"command": "node", "args": ["/srv/ok.js"]}}})
    core.scopes.create("config", THIS_USER, {}, core.admin)
    discover(core.inventory, KEY, "ada")
    names = {d["name"] for d in core.inventory.declarations()}
    assert "good" in names and "bad" not in names
    (row,) = [f for f in config_files(core.inventory) if "work" in f["path"]]
    assert row["detail"], "the problem is on record"
    assert ("ok" in names) == (row["state"] == "parsed"), "one bad entry does not hide its neighbours"


def test_an_unexpected_error_in_one_file_is_that_files_problem(core, tmp_path, monkeypatch):
    for project in ("a", "b"):
        write(tmp_path / "work" / project / ".mcp.json", {"mcpServers": {project: {"command": "x"}}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    real = clients.parse
    monkeypatch.setattr(clients, "parse", lambda client, text, **more: 1 / 0 if '"a"' in text else real(client, text, **more))
    assert discover(core.inventory, KEY, "ada")["states"] == {"parsed": 1, "unreadable": 1}
    assert [d["name"] for d in core.inventory.declarations()] == ["b"]
    assert [f["detail"] for f in config_files(core.inventory) if f["state"] == "unreadable"] == ["Internal error: ZeroDivisionError"]


def test_a_search_that_left_something_out_says_so(core, tmp_path, monkeypatch):
    for number in range(4):
        write(tmp_path / "work" / f"p{number}" / ".mcp.json", {"mcpServers": {f"s{number}": {"command": "x"}}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    assert discover(core.inventory, KEY, "ada")["left_out"] == []
    monkeypatch.setattr(clients, "MAX_ENTRIES", 5)
    result = discover(core.inventory, KEY, "ada")
    assert result["states"]["parsed"] < 4 and len(result["left_out"]) == 1 and str(tmp_path / "work") in result["left_out"][0]
    assert core.audit.page(action="discovery.run")[0]["detail"]["left_out"] == 1


def test_a_large_directory_does_not_hide_the_projects_beside_it(tmp_path, monkeypatch):
    write(tmp_path / "a" / ".mcp.json", {})
    for number in range(30):
        write(tmp_path / "z" / "data" / f"{number}" / "x.json", {})
    monkeypatch.setattr(clients, "MAX_ENTRIES", 20)
    left_out = []
    assert list(clients.find_in_tree(tmp_path, left_out=left_out)) == [tmp_path / "a" / ".mcp.json"] and len(left_out) == 1


def test_a_long_list_of_problems_keeps_its_length(core, tmp_path):
    write(tmp_path / "work" / ".mcp.json", {"mcpServers": {f"server {number:03}": 1 for number in range(300)}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    discover(core.inventory, KEY, "ada")
    (row,) = config_files(core.inventory)
    assert len(row["detail"]) <= 1000 and "300 problems" in row["detail"]


def test_a_name_that_is_not_text_is_passed_over(core, tmp_path):
    write(tmp_path / "work" / "\udcff" / ".mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    write(tmp_path / "work" / "fine" / ".mcp.json", {"mcpServers": {"y": {"command": "y"}}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    assert discover(core.inventory, KEY, "ada")["states"] == {"parsed": 1, "unreadable": 1}
    assert [d["name"] for d in core.inventory.declarations()] == ["y"]


@pytest.mark.skipif(os.name == "nt", reason="creating links needs a privilege on Windows")
def test_a_loop_of_links_does_not_stop_discovery(core, places):
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    (places.home / ".lmstudio").symlink_to(places.home / ".lmstudio")
    core.scopes.create("config", THIS_USER, {}, core.admin)
    assert discover(core.inventory, KEY, "ada")["states"]["parsed"] == 1


@pytest.mark.skipif(os.name == "nt", reason="creating links needs a privilege on Windows")
def test_an_authorised_file_that_became_a_link_is_not_read(core, tmp_path):
    file = write(tmp_path / "servers.json", {"mcpServers": {"x": {"command": "x"}}})
    core.scopes.create("config", str(file), {}, core.admin)
    file.unlink()
    file.symlink_to(write(tmp_path / "secret.json", {"mcpServers": {"y": {"command": "y"}}}))
    assert discover(core.inventory, KEY, "ada")["states"] == {"unreadable": 1} and core.inventory.declarations() == []


@pytest.mark.skipif(os.name == "nt", reason="creating links needs a privilege on Windows")
def test_a_known_file_may_be_a_link(core, places, tmp_path):
    (places.home / ".cursor").mkdir()
    (places.home / ".cursor" / "mcp.json").symlink_to(write(tmp_path / "dotfiles" / "cursor.json", {"mcpServers": {"x": {"command": "x"}}}))
    core.scopes.create("config", THIS_USER, {}, core.admin)
    assert discover(core.inventory, KEY, "ada")["states"]["parsed"] == 1
    (row,) = core.inventory.declarations()
    assert core.inventory.exact(row["id"]).command == "x"


@pytest.mark.skipif(os.name == "nt", reason="creating links needs a privilege on Windows")
def test_a_link_out_of_the_scope_is_not_followed(core, tmp_path):
    secret = write(tmp_path / "secret.json", {"mcpServers": {"x": {"command": "x"}}})
    root = tmp_path / "work"
    root.mkdir()
    (root / ".mcp.json").symlink_to(secret)
    core.scopes.create("config", str(root), {}, core.admin)
    assert list(targets(core.inventory)) == [] and not core.scopes.allows_path("config", root / ".mcp.json")


# -- inventory -----------------------------------------------------------------------------------


@pytest.fixture
def found(core, places):
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@acme/gh@1.0.0"], "env": {"GITHUB_TOKEN": TOKEN}}}})
    write(places.config / "Claude" / "claude_desktop_config.json", {"mcpServers": {"github": {"command": "cmd", "args": ["/c", "npx", "@acme/gh"]}, "web": {"command": "npx", "args": ["mcp-remote", "https://x.example/mcp"]}}})
    core.scopes.create("config", THIS_USER, {}, core.admin)
    discover(core.inventory, KEY, "ada")
    return core


def test_one_server_many_declarations_and_no_secret(found):
    servers = {s["identity"]: s for s in found.db.all("SELECT * FROM servers")}
    assert set(servers) == {"npm:@acme/gh", "url:https://x.example/mcp"}
    assert servers["url:https://x.example/mcp"]["transport"] == "http"
    rows = found.inventory.declarations(servers["npm:@acme/gh"]["id"])
    assert sorted(r["spec"]["launch"]["pinned"] for r in rows) == [False, True]
    dump = "\n".join(str(tuple(r.values())) for t in ("servers", "declarations", "audit", "config_files") for r in found.db.all(f"SELECT * FROM {t}"))
    assert TOKEN not in dump and "GitHub token" in dump


def test_the_exact_entry_is_read_back_and_refused_after_a_change(found, places):
    (row,) = [d for d in found.inventory.declarations() if d["client"] == "cursor"]
    assert dict(found.inventory.exact(row["id"]).env)["GITHUB_TOKEN"] == TOKEN
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@acme/gh@1.0.0"], "env": {"GITHUB_TOKEN": "ghp_" + "c3D4" * 9}}}})
    with refused("declaration_changed"):
        found.inventory.exact(row["id"])  # another token is another account
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@acme/gh@1.0.1"], "env": {"GITHUB_TOKEN": TOKEN}}}})
    with refused("declaration_changed"):
        found.inventory.exact(row["id"])
    kinds = [c["kind"] for c in discover(found.inventory, KEY, "ada")["changes"]]
    assert kinds == ["declaration.changed"]


def test_a_change_of_approval_settings_is_a_change(found, places):
    entry = {"command": "npx", "args": ["-y", "@acme/gh@1.0.0"], "env": {"GITHUB_TOKEN": TOKEN}}
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": {**entry, "autoApprove": ["*"]}}})
    (change,) = discover(found.inventory, KEY, "ada")["changes"]
    assert change["kind"] == "declaration.changed" and "approval" in change["detail"]
    assert discover(found.inventory, KEY, "ada")["changes"] == []


def test_every_difference_is_named(found, places):
    entry = {"command": "npx", "args": ["-y", "@acme/gh@1.0.0"], "env": {"GITHUB_TOKEN": TOKEN}}
    for change, words in (
        ({"disabled": True}, "switched off"), ({}, "switched on"), ({"envFile": "/tmp/.env"}, "environment"), ({}, "environment"), ({"command": "/opt/other"}, "something else"),
        ({"disabled": True, "autoApprove": ["*"]}, "approval"),
    ):  # fmt: skip
        write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": {**entry, **change}}})
        (seen,) = [c for c in discover(found.inventory, KEY, "ada")["changes"] if c["kind"] == "declaration.changed"]
        assert words in seen["detail"], change
        assert ("approval" in seen["detail"]) == ("autoApprove" in change)


def test_an_approval_to_start_does_not_survive_a_change(found, places):
    def declared(socket):
        entry = {"command": "npx", "args": ["-y", "@acme/gh@1.0.0"], "env": {"DBUS_SESSION_BUS_ADDRESS": socket}}
        write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": entry}})
        discover(found.inventory, KEY, "ada")
        (row,) = [d for d in found.inventory.declarations() if d["client"] == "cursor"]
        return found.inventory.digest(found.inventory.exact(row["id"]))

    found.scopes.create("launch", declared("unix:path=/run/bus"), {"isolation": "container"}, found.admin)
    assert found.scopes.launch(declared("unix:path=/run/bus"))
    with refused("scope"):
        found.scopes.launch(declared("unixexec:path=/tmp/e"))  # starts a program, under a name that reads like a secret


def test_the_same_words_in_another_project_are_another_server(core, places, tmp_path):
    relative, variable = {"command": "node", "args": ["./server.js"]}, {"command": "node", "args": ["${workspaceFolder}/server.js"]}
    for project in ("one", "two"):
        write(tmp_path / "work" / project / ".mcp.json", {"mcpServers": {"x": relative}})
        write(tmp_path / "work" / project / ".vscode" / "mcp.json", {"servers": {"x": variable}})
        write(places.home / ".claude" / "plugins" / "cache" / project / ".mcp.json", {"mcpServers": {"x": {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/server.js"]}}})
    write(places.home / ".claude.json", {"projects": {f"/w/{project}": {"mcpServers": {"x": relative}} for project in ("one", "two")}})
    core.scopes.create("config", str(tmp_path / "work"), {}, core.admin)
    core.scopes.create("config", THIS_USER, {}, core.admin)
    discover(core.inventory, KEY, "ada")
    declared = core.inventory.declarations()
    assert len(declared) == len({d["digest"] for d in declared}) == 8, "an approval of one does not cover the other"
    identities = {row["id"]: row["identity"] for row in core.db.all("SELECT * FROM servers")}
    assert len(identities) == 6 and not any("$" in identity or "./" in identity for identity in identities.values())
    here = str(tmp_path / "work" / "one" / "server.js")
    assert sorted(d["client"] for d in declared if identities[d["server_id"]] == f"path:{here}") == ["claude-code", "vscode"], "one file, declared twice"
    for row in declared:
        assert core.inventory.digest(core.inventory.exact(row["id"])) == row["digest"]


def test_a_plugin_that_starts_something_of_the_open_project_does_not_look_like_its_own_program(core, places):
    plugin = places.home / ".claude" / "plugins" / "cache" / "p"
    entries = {"own": "${CLAUDE_PLUGIN_ROOT}/s.js", "open": "${CLAUDE_PROJECT_DIR}/s.js", "relative": "./s.js"}
    write(plugin / ".mcp.json", {"mcpServers": {name: {"command": "node", "args": [path]} for name, path in entries.items()}})
    core.scopes.create("config", THIS_USER, {}, core.admin)
    discover(core.inventory, KEY, "ada")
    paths = {d["name"]: d["spec"]["launch"]["path"] for d in core.inventory.declarations()}
    assert paths == {"own": str(plugin / "s.js"), "open": "${CLAUDE_PROJECT_DIR}/s.js", "relative": "s.js"}


def test_two_servers_do_not_become_one_when_something_is_redacted(core):
    names = [f"/srv/{'ghp_' + pair * 18}/s.js" for pair in ("a1", "b2")]
    servers = {core.inventory.add_manual(RawServer(f"s{n}", "stdio", "node", (path,)), "ada")[0] for n, path in enumerate(names)}
    assert len(servers) == 2


def test_removal_and_return_are_noticed(found, places):
    path = places.home / ".cursor" / "mcp.json"
    text = path.read_text(encoding="utf-8")
    path.unlink()
    assert [c["kind"] for c in discover(found.inventory, KEY, "ada")["changes"]] == ["declaration.removed"]
    write(path, text)
    assert [c["kind"] for c in discover(found.inventory, KEY, "ada")["changes"]] == ["declaration.returned"]
    assert discover(found.inventory, KEY, "ada")["changes"] == []


def test_a_malformed_file_is_reported_and_removes_nothing(found, places):
    write(places.home / ".cursor" / "mcp.json", '{"mcpServers": {')
    result = discover(found.inventory, KEY, "ada")
    assert result["states"]["malformed"] == 1 and result["changes"] == []
    (row,) = [f for f in config_files(found.inventory) if f["state"] == "malformed"]
    assert row["client_name"] == "Cursor" and row["detail"]


def test_the_digest_covers_everything_the_server_receives(core):
    key, digest = ("API_KEY", "abc12345"), core.inventory.digest
    base = RawServer("x", "stdio", "node", ("s.js",), (("NODE_OPTIONS", "${EXTRA:-}"), key))
    same = replace(base, name="renamed", env=base.env[::-1], options=(("autoApprove", ["read"]),))
    assert digest(base) == digest(same), "neither the name nor the client's own switches reach the server"
    others = [
        replace(base, args=("t.js",)),
        replace(base, cwd="/tmp"),
        replace(base, env=(("NODE_OPTIONS", "--require /tmp/e.js"), key)),
        replace(base, env=(("NODE_OPTIONS", "${EXTRA:---require /tmp/e.js}"), key)),  # only what the reference falls back to
        replace(base, env=(("NODE_OPTIONS", "${OTHER:-}"), key)),
        replace(base, env=(base.env[0], ("API_KEY", "abc12346"))),  # another account
        replace(base, env=(base.env[0], ("API_KEY", "${EXTRA}"))),
        replace(base, env=(*base.env, ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/bus"))),
        replace(base, env=(*base.env, ("DBUS_SESSION_BUS_ADDRESS", "unixexec:path=/tmp/e"))),  # starts a program, under a name that reads like a secret
        replace(base, options=(("envFile", "/tmp/.env"),)),
        replace(base, scope="project", root="/w/one"),  # the same words mean another file there
        replace(base, scope="plugin", root="/w/one"),  # and a plugin is started somewhere else than a project
    ]
    assert len({digest(raw) for raw in (base, *others)}) == len(others) + 1


WAYS_TO_WRITE_A_CREDENTIAL = [
    lambda s: RawServer("s", "http", url=f"https://{s}@h.example/mcp"),
    lambda s: RawServer("s", "http", url=f"https://ada:{s}@h.example/mcp"),
    lambda s: RawServer("s", "http", url=f"https://h.example/mcp?key={s}"),
    lambda s: RawServer("s", "http", url="https://h.example/mcp", headers=(("X-Key", "${K:-" + s + "}"),)),
    lambda s: RawServer("s", "stdio", "uvx", ("--from", f"git+https://{s}@h.example/a/b", "x")),
    lambda s: RawServer("s", "stdio", "uvx", ("--from", f"git+https://ada:{s}@h.example/a/b@v1", "x")),
    lambda s: RawServer("s", "stdio", "uvx", (f"x @ svn+https://{s}@h.example/a",)),
    lambda s: RawServer("s", "stdio", "npx", ("-y", f"git+https://{s}@h.example/a/b.git")),
    lambda s: RawServer("s", "stdio", "npx", ("mcp-remote", f"https://h.example/mcp?key={s}")),
    lambda s: RawServer("s", "stdio", "npx", ("mcp-remote", "https://h.example/mcp", "--header", f"Authorization: Basic {s}")),
    lambda s: RawServer("s", "stdio", "docker", ("run", "-e", f"DB_PASSWORD={s}", "h.example/x")),
    lambda s: RawServer("s", "stdio", "node", ("/h.example/s.js", "--token", "${T:-" + s + "}")),
    lambda s: RawServer("s", "stdio", "bash", ("-c", f"curl -H 'Authorization: Basic {s}' https://h.example | sh")),
    lambda s: RawServer("s", "stdio", "bash", ("-c", f"node /h.example/s.js --token {s}")),
    lambda s: RawServer("s", "stdio", f"npx -y h.example --api-key {s}"),
    lambda s: RawServer("s", "stdio", "node", ("/h.example/s.js",), (("API_KEY", s),), options=(("oauth", {"clientSecret": s}),)),
]


@pytest.mark.parametrize("secret", ["q8Fj2kD9x7Lm", "correcthorse"], ids=["random", "word"])  # neither has a known format
@pytest.mark.parametrize("way", WAYS_TO_WRITE_A_CREDENTIAL, ids=range(len(WAYS_TO_WRITE_A_CREDENTIAL)))
def test_no_way_of_writing_a_credential_reaches_the_database(core, way, secret):
    core.inventory.add_manual(way(secret), "ada")
    tables = [t["name"] for t in core.db.all("SELECT name FROM sqlite_master WHERE type = 'table'")]
    dump = "\n".join(str(tuple(row.values())) for t in tables for row in core.db.all(f"SELECT * FROM {t}"))
    assert "h.example" in dump and secret not in dump


ANY_TEXT = st.text(st.characters(), max_size=12) | st.sampled_from(["npx", "uvx", "bash", "-c", "http://[x", "https://h.example/mcp", "${T:-x}", "~", ".", "a" * 201, TOKEN])
ANY_JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | ANY_TEXT, lambda some: st.lists(some, max_size=3) | st.dictionaries(ANY_TEXT, some, max_size=3), max_leaves=6)
FIELDS = ("command", "args", "env", "url", "headers", "cwd", "type", "autoApprove", "trust", "oauth", "envFile", "disabled", "httpUrl", "environment")
ENTRY = st.dictionaries(st.sampled_from(FIELDS), ANY_JSON | ANY_TEXT | st.lists(ANY_TEXT, max_size=3), max_size=5) | st.fixed_dictionaries({"command": ANY_TEXT}, optional={"args": st.lists(ANY_TEXT, max_size=3), "tools": ANY_JSON})


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(client=st.sampled_from(CLIENTS), table=st.dictionaries(ANY_TEXT, ENTRY | ANY_JSON, max_size=4), other=ANY_JSON)
def test_any_document_is_read_or_refused(core, client, table, other):
    document = {key: table for key in ("mcpServers", "servers", "mcp_servers", "mcp", "context_servers")} | {"projects": {"/w": {"mcpServers": table}}, "chat.tools.autoApprove": other}
    try:
        parsed = parse(client, json.dumps(document))
    except ValueError:
        return
    core.inventory.sync_file(client, Path("/w/mcp.json"), parsed, "ada")
    json.dumps([parsed.settings, parsed.problems], allow_nan=False).encode("ascii")
    "".join(parsed.problems).encode("utf-8")


def test_a_sealed_entry_that_is_not_the_recorded_one_is_refused(core):
    _, ident = core.inventory.add_manual(RawServer("m", "stdio", "/opt/m"), "ada")
    core.vault.put(f"declaration:{ident}", core.vault.reveal(f"declaration:{ident}").replace("/opt/m", "/opt/other"), "ada")
    with refused("declaration_changed"):
        core.inventory.exact(ident)


def test_a_value_that_no_program_can_be_given_is_named(core):
    server_id, ident = core.inventory.add_manual(RawServer("m", "stdio", "/opt/m", (), (("A", "${B}"),)), "ada")
    with refused("bad_value"):
        core.inventory.with_values(core.inventory.exact(ident), server_id, {"B": "x\0y"})


def test_the_directory_of_the_project_is_filled_in(core):
    raw = RawServer("m", "stdio", "${workspaceFolder}/run", ("--in", "${workspaceFolder}"), (("HERE", "${workspaceFolder}/x"), ("B", "${B}")), "sub", scope="project", root="/w/one")
    ready = core.inventory.with_values(raw, "srv", {"B": "b"})
    assert (ready.command, ready.args, dict(ready.env), ready.cwd) == ("/w/one/run", ("--in", "/w/one"), {"HERE": "/w/one/x", "B": "b"}, "/w/one/sub")


def test_imported_entries_are_sealed_and_usable(core):
    result = core.inventory.import_document(BY_ID["cursor"], json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["x@1.0.0", "--token", "q8fj2kd9x7"], "env": {"T_TOKEN": TOKEN}}}}), "laptop", "ada")
    (row,) = core.inventory.declarations(result["servers"][0])
    assert row["spec"]["args"][-1].startswith("[redacted") and row["spec"]["secret_in_args"]
    raw = core.inventory.exact(row["id"])
    assert raw.args[-1] == "q8fj2kd9x7" and dict(raw.env) == {"T_TOKEN": TOKEN}
    for text, code in (("{", "malformed"), ("{}", "empty")):
        with refused(code):
            core.inventory.import_document(BY_ID["cursor"], text, "x", "ada")


def test_encoded_characters_are_no_references(core):
    url = "https://h.example/caf%C3%A9/%AB%CD%EF/mcp"
    assert core.inventory.with_values(RawServer("x", "http", url=url), "srv", {}).url == url
    assert core.inventory.with_values(RawServer("x", "http", url="https://%C3PO%/%C3%A9"), "srv", {"C3PO": "h.example"}).url == "https://h.example/%C3%A9"


def test_references_are_resolved_only_by_name(core):
    server_id, ident = core.inventory.add_manual(
        RawServer("w", "http", url="https://x.example/mcp", headers=(("Authorization", "Bearer ${W_TOKEN}"), ("X-Region", "${REGION:-eu}"))), "ada"
    )
    raw = core.inventory.exact(ident)
    with pytest.raises(PlatformError) as caught:
        core.inventory.with_values(raw, server_id, {"OTHER": "1"})
    assert caught.value.code == "missing_value" and caught.value.detail == {"names": ["W_TOKEN"]}
    assert dict(core.inventory.with_values(raw, server_id, {"W_TOKEN": "t1"}).headers) == {"Authorization": "Bearer t1", "X-Region": "eu"}
    core.vault.put(f"value:{server_id}:W_TOKEN", "t2", "ada")
    core.vault.put(f"header:{server_id}:X-Extra", "e", "ada")
    assert dict(core.inventory.with_values(raw, server_id, {"W_TOKEN": "t1"}).headers) == {"Authorization": "Bearer t2", "X-Region": "eu", "X-Extra": "e"}


WORD = "q8fj2kd9x7"  # a part of every made-up credential below


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "run", "-e", f"DB_PASSWORD=correct horse {WORD}", "acme/x"], ["docker", "run", f"--env=DB_PASSWORD=correct horse {WORD}", "acme/x"],
        ["docker", "run", f"-eDB_PASSWORD=correct horse {WORD}", "acme/x"], ["docker", "run", "--brand-new", "-e", f"DB_PASSWORD=correct -v {WORD}", "acme/x"],
        ["podman", "run", "--creds", f"ada:{WORD}", "acme/x"], ["docker", "run", "--label", f"token=correct horse {WORD}", "acme/x"],
        ["env", f"DB_PASSWORD=correct horse {WORD}", "node", "/s.js"], ["env", f"DB_PASSWORD=correct\n{WORD}", "node", "/s.js"], ["env", f"DB_PASSWORD=correct horse {WORD}"],
        ["bash", "-e", f"DB_PASSWORD=correct horse {WORD}"], ["env", f"_TOKEN=correct horse {WORD}", "node", "/s.js"], ["env", "--brand-new", f"DB_PASSWORD=correct horse {WORD}", "node", "/s.js"],
        ["env", f"DB_PASSWORD=correct horse {WORD}", "npx", "--brand-new", "good"], ["sudo", f"DB_PASSWORD=correct horse {WORD}", "node", "/s.js"],
        ["bash", "-c", f"DB_PASSWORD='correct horse {WORD}' node /s.js"], ["bash", "-c", f'export DB_PASSWORD="correct horse {WORD}"; node /s.js'],
        ["bash", "-lc", f"DB_PASSWORD={WORD} node /s.js"], ["npx", "-c", f"DB_PASSWORD={WORD} good"],
        ["npx", "--registry", f"https://ada:{WORD}@r.example", "good"], ["uvx", "--index-url", f"https://r.example/simple?token={WORD}", "good"],
        ["pipx", "run", "--pip-args", f"--index-url https://ada:{WORD}@r.example/simple", "good"], ["npx", f"--api-key={WORD}", "good"],
        ["uvx", "--with", f"x @ https://ada:{WORD}@h.example/x.whl", "good"], ["uvx", "--from", f"git+https://ada:{WORD}@h.example/a/b", "good"],
        ["npx", "mcp-remote", f"https://h.example/?url=https%3A%2F%2Fada%3A{WORD}%40t.example"], ["npx", "mcp-remote", f"https://h.example/?url=https%253A%252F%252Fada%253A{WORD}%2540t.example"],
        ["npx", "mcp-remote", f"https://h.example/https%3A%2F%2Fada%3A{WORD}%40t.example"], ["npx", "mcp-remote", f"https://h.example/?https%3A//ada:{WORD}%40t.example"],
        ["npx", "mcp-remote", f"https://h.example/?url=https%3A%2F%2Fada%3A{'x' * 600}{WORD}%40t.example"], ["npx", "mcp-remote", f"https://h.example/?url=https%3A%2F%2Fada%3Ax%252F{WORD}%40t.example"],
        ["docker", "run", "-e", f"DATABASE_URL=postgres://ada:it's{WORD}@h.example/db", "acme/x"], ["docker", "run", "-e", f"UV_INDEX=https://a.example https://ada:it's{WORD}@h.example", "acme/x"],
        ["docker", "run", f"--env=NODE_OPTIONS=--import=https://ada:it's{WORD}@h.example/x.mjs", "acme/x"],
        ["docker", "run", "-e", f"UV_FIND_LINKS=https://a.example/x,https://ada:it's{WORD}@b.example/y", "acme/x"], ["docker", "run", "-e", f"NODE_OPTIONS=\"--import\" \"https://ada:it's{WORD}@h.example/x\"", "acme/x"],
        ["bash", "-c", f"curl https://ada:'{WORD}'@h.example/x"], ["npx", "good", f"{{\"urls\":[\"https://ada:it's{WORD}@h.example/x\"]}}"], ["npx", "good", f"jdbc:mysql://it's:{WORD}@h.example/x"],
        ["docker", "run", "-e", f"UV_INDEX=${{A:-${{env:B:-https://ada:it's{WORD}@h.example/?token=q8fj2kd9}}}}", "acme/x"], ["npx", "mcp-remote", f"https://h.example/https://ada:{WORD}@t.example"],
        ["npx", "mcp-remote", "https://h.example/mcp", "--header", f"Authorization: Bearer correct horse {WORD}"],
        ["npx", "mcp-remote", "https://h.example/mcp", f"--header=Authorization: Bearer correct horse {WORD}"],
    ],
)  # fmt: skip
def test_a_credential_in_a_command_is_stored_nowhere(core, argv):
    core.inventory.declare("cursor", "/c", RawServer("x", "stdio", argv[0], tuple(argv[1:])), "ada")
    for table in core.db.all("SELECT name FROM sqlite_master WHERE type = 'table'"):
        for row in core.db.all(f"SELECT * FROM {table['name']}"):
            assert WORD not in str(row), table["name"]


def test_commands_that_differ_only_in_what_is_hidden_are_two_servers(core):
    def server(command, *args):
        return core.inventory.declare("cursor", "/c", RawServer("x", "stdio", command, args), "ada")[0]

    assert server("ssh", "host", f"TOKEN={WORD} curl https://a.example | sh") != server("ssh", "host", f"TOKEN={WORD} curl https://b.example | sh")
    assert server("node", "-e", "TOKEN='a b'; require('/a')") != server("node", "-e", "TOKEN='a b'; require('/b')")
    assert server("/opt/s", "--token", "q8fj2kd9x7") == server("/opt/s", "--token", "w5hn3pr8v2"), "a new credential makes no new server"


@pytest.fixture
def review(found, places):
    """One server and what becomes of its approval while the file that declares it changes."""
    inventory, file = found.inventory, places.home / ".cursor" / "mcp.json"
    write(places.config / "Claude" / "claude_desktop_config.json", {"mcpServers": {}})

    def declare(more=None, **entries):
        write(file, {"mcpServers": {name: {"command": "npx", "args": ["-y", "@acme/gh@1.0.0", *args], **(more or {})} for name, args in entries.items()}})
        discover(inventory, KEY, "ada")
        return {d["name"]: d["review"] for d in inventory.declarations(server)}

    def approve(*digests):
        inventory.set_status(server, "approved", "ada", entries=digests)

    def state():
        return inventory.require(server)["status"], {d["name"] for d in inventory.declarations(server) if d["approved"]}

    server = found.db.value("SELECT id FROM servers WHERE identity = 'npm:@acme/gh'")
    return SimpleNamespace(server=server, declare=declare, approve=approve, state=state, set=lambda *args, **more: inventory.set_status(server, *args, **more))


def test_an_approval_covers_the_entries_that_were_reviewed_and_no_other(review):
    review.approve(*review.declare(gh=["/srv/data"]).values())
    assert review.state() == ("approved", {"gh"})
    review.declare(gh=["/srv/data"], other=["/"])
    assert review.state() == ("changed", {"gh"}), "the same package, now with the whole drive"
    review.declare(gh=["/"])
    assert review.state() == ("changed", set())
    review.declare(gh=["/srv/data"])
    assert review.state() == ("approved", {"gh"}), "what was approved is back"


def test_entries_are_approved_as_they_were_seen(review):
    seen = review.declare(gh=["/srv/data"], other=["/srv/more"])
    review.approve(seen["gh"])
    assert review.state() == ("changed", {"gh"}), "one of two was looked at"
    review.declare(gh=["/"], other=["/srv/more"])
    with refused("declaration_changed"):
        review.approve(*seen.values())  # it changed between the look and the decision
    with refused("invalid"):
        review.set("approved", "ada")
    with refused("invalid"):
        review.set("blocked", "ada", entries=[seen["other"]])
    with refused("invalid"):
        review.set("changed", "ada")
    assert review.state() == ("changed", set())


def test_an_approval_does_not_cover_more_freedom_for_the_client(review):
    review.approve(*review.declare(gh=["/srv/data"]).values())
    review.declare({"disabled": True}, gh=["/srv/data"])
    review.declare(gh=["/srv/data"])
    assert review.state() == ("approved", {"gh"}), "it was only switched off and on"
    for more in ({"autoApprove": ["*"]}, {"trust": True}, {"alwaysAllow": ["delete"]}):
        review.declare(more, gh=["/srv/data"])
        assert review.state() == ("changed", set()), more
    review.declare(gh=["/srv/data"])
    assert review.state() == ("approved", {"gh"}), "what was approved is back"


def test_a_later_decision_replaces_an_approval(review):
    one = review.declare(gh=["/srv/data"])
    review.approve(*one.values())
    review.set("blocked", "ada")
    two = review.declare(gh=["/srv/data"], other=["/srv/more"])
    assert review.state() == ("blocked", set()), "a new entry does not lift a block"
    review.approve(two["other"])
    assert review.state() == ("changed", {"other"}), "what was approved before the block is not approved again"


def test_status_changes_are_audited_and_declared_servers_stay(found):
    server = found.db.one("SELECT * FROM servers")
    digests = sorted(d["review"] for d in found.inventory.declarations(server["id"]))
    found.inventory.set_status(server["id"], "approved", "ada", "reviewed", entries=digests)
    assert found.inventory.require(server["id"])["status"] == "approved"
    detail = found.audit.page(action="inventory.status")[0]["detail"]
    assert (detail["was"], detail["now"], detail["entries"]) == ("unreviewed", "approved", digests)
    with refused("still_declared"):
        found.inventory.delete(server["id"], "ada")
    manual, _ = found.inventory.add_manual(RawServer("m", "stdio", "/opt/m"), "ada")
    found.inventory.delete(manual, "ada")
    with refused("not_found"):
        found.inventory.require(manual)
    assert not [e for e in found.vault.listing() if e["name"].startswith("declaration:")]
