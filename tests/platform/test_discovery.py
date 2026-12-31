"""Client configurations: every format, the scopes around them, and what the inventory makes of them."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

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
        assert clients.client_for(path, places).id == client.id or client.id == "claude-code"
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
    found = {(client.id, path.name) for client, path, _ in targets(core.inventory)}
    assert found == {("claude-code", ".mcp.json"), ("vscode", "mcp.json")}


def test_a_typed_path_may_use_them(core, tmp_path, monkeypatch):
    monkeypatch.setenv("WORK_FOR_TEST", str(tmp_path))
    assert normal_path("$WORK_FOR_TEST/x") == (tmp_path / "x").resolve() and normal_path(" ~/x ") == (Path.home() / "x").resolve()
    for bad in ("x", "", "~nobody-of-this-name/x", str(tmp_path / "a\0b"), str(tmp_path / "\udcff")):
        with refused("invalid"):
            core.scopes.create("config", bad, {}, core.admin)


def test_network_paths_are_refused():
    for path in ("\\\\server\\share\\x", "//server/share/x", "\\/server/x"):
        with refused("invalid"):
            normal_path(path)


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
    assert found.inventory.exact(row["id"]), "a rotated credential is the same command"
    write(places.home / ".cursor" / "mcp.json", {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@acme/gh@1.0.1"], "env": {"GITHUB_TOKEN": TOKEN}}}})
    with refused("declaration_changed"):
        found.inventory.exact(row["id"])
    kinds = [c["kind"] for c in discover(found.inventory, KEY, "ada")["changes"]]
    assert kinds == ["declaration.changed"]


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


def test_the_digest_covers_what_can_change_execution(core):
    base = RawServer("x", "stdio", "node", ("s.js",), (("NODE_OPTIONS", ""), ("API_KEY", "abc12345")))
    digest = core.inventory.digest
    assert digest(base) == digest(RawServer("renamed", "stdio", "node", ("s.js",), (("API_KEY", "rotated99"), ("NODE_OPTIONS", ""))))
    for other in (
        RawServer("x", "stdio", "node", ("t.js",), base.env),
        RawServer("x", "stdio", "node", ("s.js",), (("NODE_OPTIONS", "--require /tmp/e.js"), ("API_KEY", "abc12345"))),
        RawServer("x", "stdio", "node", ("s.js",), base.env, "/tmp"),
        RawServer("x", "stdio", "node", ("s.js",), (*base.env, ("EXTRA_TOKEN", "x"))),
    ):
        assert digest(base) != digest(other)


def test_imported_entries_are_sealed_and_usable(core):
    result = core.inventory.import_document(BY_ID["cursor"], json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["x@1.0.0", "--token", "q8fj2kd9x7"], "env": {"T_TOKEN": TOKEN}}}}), "laptop", "ada")
    (row,) = core.inventory.declarations(result["servers"][0])
    assert row["spec"]["args"][-1].startswith("[redacted") and row["spec"]["secret_in_args"]
    raw = core.inventory.exact(row["id"])
    assert raw.args[-1] == "q8fj2kd9x7" and dict(raw.env) == {"T_TOKEN": TOKEN}
    for text, code in (("{", "malformed"), ("{}", "empty")):
        with refused(code):
            core.inventory.import_document(BY_ID["cursor"], text, "x", "ada")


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


def test_status_changes_are_audited_and_declared_servers_stay(found):
    server = found.db.one("SELECT * FROM servers")
    found.inventory.set_status(server["id"], "approved", "ada", "reviewed")
    assert found.inventory.require(server["id"])["status"] == "approved"
    assert found.audit.page(action="inventory.status")[0]["detail"]["now"] == "approved"
    with refused("still_declared"):
        found.inventory.delete(server["id"], "ada")
    manual, _ = found.inventory.add_manual(RawServer("m", "stdio", "/opt/m"), "ada")
    found.inventory.delete(manual, "ada")
    with refused("not_found"):
        found.inventory.require(manual)
    assert not [e for e in found.vault.listing() if e["name"].startswith("declaration:")]
