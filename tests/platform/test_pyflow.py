"""The Python data-flow analysis: what it follows, and what it accepts as a check."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from permitlayer_platform.analysis.pyflow import analyse

HEAD = """
import os, re, shlex, subprocess, sqlite3, json, sys, logging, pickle, yaml, asyncio, httpx, requests, jinja2
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlparse, urljoin, quote
from pydantic import Field
from mcp.server.fastmcp import FastMCP, Context
mcp = FastMCP("x")
ROOT = Path("/srv/data").resolve()
API = "https://api.example.com"
BASE = os.environ.get("BASE_URL", "https://api.example.com")
ALLOWED = {"a.example.com"}
db = sqlite3.connect("x.db")
logger = logging.getLogger(__name__)
"""


def run(tmp_path: Path, code: str, **files: str):
    (tmp_path / "server.py").write_text(HEAD + textwrap.dedent(code), encoding="utf-8")
    for name, text in files.items():
        path = tmp_path / (name.replace("__", "/") + ".py")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    report = analyse(tmp_path, sorted(tmp_path.rglob("*.py")))
    assert not report.unreadable
    return report


def kinds(report):
    return {f.kind for f in report.flows}


def tool(body: str, params: str = "x: str", decorator: str = "@mcp.tool()", prefix: str = "async def") -> str:
    return f"{decorator}\n{prefix} t({params}):\n" + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n"


# (kind, vulnerable, safe twin)
PAIRS = [
    ("command", 'subprocess.run(f"ping {x}", shell=True)', 'subprocess.run(["ping", "-c", "1", "--", x])'),
    ("command", 'os.system("ls " + x)', 'os.system("ls " + shlex.quote(x))'),
    ("command", 'await asyncio.create_subprocess_shell("git log %s" % x)', 'await asyncio.create_subprocess_exec("git", "log", "--", x)'),
    ("any-command", "subprocess.check_output(x, shell=True)", 'subprocess.check_output("uptime", shell=True)'),
    ("any-command", "subprocess.run(shlex.split(x))", 'subprocess.run(["uptime"])'),
    ("argument", 'subprocess.run(["git", "log", x])', 'subprocess.run(["git", "log", f"--grep={x}"])'),
    ("argument", 'cmd = ["git", "clone"]\ncmd.append(x)\nsubprocess.run(cmd)', 'cmd = ["git", "clone", "--"]\ncmd.append(x)\nsubprocess.run(cmd)'),
    ("code", "return eval(x)", "return json.loads(x)"),
    ("path", "return open(x).read()", 'return open("/srv/data/fixed.txt").read()'),
    ("path", "return (ROOT / x).read_text()", "return (ROOT / Path(x).name).read_text()"),
    ("path", "p = os.path.join('/srv', x)\nreturn open(p).read()", "p = os.path.join('/srv', os.path.basename(x))\nreturn open(p).read()"),
    ("url", "return httpx.get(x).text", 'return httpx.get(f"{API}/items/{x}").text'),
    ("url", "return requests.get(urljoin(API, x), timeout=5).text", "return requests.get(API, params={'q': x}, timeout=5).text"),
    ("url", 'return httpx.get(f"https://{x}/status").text', 'return httpx.get(f"https://api.example.com/{x}/status").text'),
    ("url", 'return httpx.get("http://" + x).text', 'return httpx.get(BASE + "/" + quote(x)).text'),
    ("sql", "return db.execute(f\"SELECT * FROM t WHERE n = '{x}'\").fetchall()", 'return db.execute("SELECT * FROM t WHERE n = ?", (x,)).fetchall()'),
    ("sql", 'cur = db.cursor()\ncur.execute("DELETE FROM t WHERE id=" + x)', 'cur = db.cursor()\ncur.execute("DELETE FROM t WHERE id=?", [x])'),
    ("any-sql", "return db.execute(x).fetchall()", 'return db.execute("SELECT 1").fetchall()'),
    ("template", "return jinja2.Template(x).render()", 'return jinja2.Template("{{ v }}").render(v=x)'),
    ("deserialize", "return str(pickle.loads(bytes.fromhex(x)))", "return str(json.loads(x))"),
    ("deserialize", "return yaml.load(x)", "return yaml.load(x, Loader=yaml.SafeLoader)"),
    ("returned", "return dict(os.environ)", "return {'home': os.environ.get('HOME')}"),
    ("returned", "return f\"key {os.environ['API_KEY']}\"", "k = os.environ['API_KEY']\nreturn httpx.get(API, headers={'X-Api-Key': k}).text"),
    ("logged", "logger.info('using %s', os.getenv('API_TOKEN'))", "logger.info('token set: %s', bool(os.getenv('API_TOKEN')))"),
]  # fmt: skip


@pytest.mark.parametrize(("kind", "bad", "good"), PAIRS, ids=[f"{i}-{p[0]}" for i, p in enumerate(PAIRS)])
def test_vulnerable_and_safe(tmp_path, kind, bad, good):
    (tmp_path / "bad").mkdir()
    (tmp_path / "good").mkdir()
    found = run(tmp_path / "bad", tool(bad))
    assert kind in kinds(found), found.flows
    assert kinds(run(tmp_path / "good", tool(good))) == set()


CONTAINED = [
    "p = (ROOT / x).resolve()\nif not p.is_relative_to(ROOT):\n    raise ValueError('outside')\nreturn p.read_text()",
    "p = (ROOT / x).resolve()\nif p.is_relative_to(ROOT):\n    return p.read_text()\nreturn 'no'",
    "p = os.path.realpath(os.path.join('/srv', x))\nif not p.startswith('/srv/'):\n    return 'no'\nreturn open(p).read()",
    "p = os.path.realpath(x)\nif os.path.commonpath([p, '/srv']) != '/srv':\n    raise ValueError\nreturn open(p).read()",
    "p = (ROOT / x).resolve()\ntry:\n    p.relative_to(ROOT)\nexcept ValueError:\n    raise PermissionError\nreturn p.read_text()",
    "p = (ROOT / x).resolve()\nassert p.is_relative_to(ROOT)\nreturn p.read_text()",
    "p = Path(x).resolve()\nif not any(p.is_relative_to(d) for d in [ROOT]):\n    raise ValueError\nreturn p.read_text()",
]


@pytest.mark.parametrize("body", CONTAINED)
def test_containment_checks_are_accepted(tmp_path, body):
    assert kinds(run(tmp_path, tool(body))) == set()


INCOMPLETE = [
    "if '..' in x:\n    raise ValueError\nreturn open(os.path.join('/srv', x)).read()",  # an absolute path replaces /srv
    "p = ROOT / x\nif not p.is_relative_to(ROOT):\n    raise ValueError\nreturn p.read_text()",  # not resolved: '..' passes
    "p = os.path.join('/srv', x)\nif not p.startswith('/srv'):\n    raise ValueError\nreturn open(p).read()",
]


@pytest.mark.parametrize("body", INCOMPLETE)
def test_incomplete_checks_are_reported_as_such(tmp_path, body):
    (flow,) = run(tmp_path, tool(body)).flows
    assert flow.kind == "path" and flow.weak


@pytest.mark.parametrize(
    "body",
    [
        "p = (ROOT / x).resolve()\nif not p.is_relative_to(ROOT):\n    print('outside', file=sys.stderr)\nreturn p.read_text()",  # it only complains
        "p = (ROOT / x).resolve()\nif p.is_relative_to(ROOT):\n    pass\nreturn p.read_text()",
        "q = Path('/x').resolve()\nif not q.is_relative_to(ROOT):\n    raise ValueError\nreturn (ROOT / x).read_text()",  # checks something else
    ],
)
def test_checks_that_do_not_stop_anything(tmp_path, body):
    (flow,) = run(tmp_path, tool(body)).flows
    assert flow.kind == "path" and not flow.weak


@pytest.mark.parametrize(
    ("body", "params"),
    [
        ("os.system(f'kill {x}')", "x: int"),
        ("os.system(f'kill {x}')", "x: Literal['a', 'b']"),
        ("os.system(f'kill {x}')", "x: Annotated[str, Field(pattern=r'^[a-z]+$')]"),
        ("os.system(f'kill {x}')", "x: int | None = None"),
        ("os.system(f'kill {int(x)}')", "x: str"),
        ("if x not in ('a', 'b'):\n    raise ValueError\nos.system(f'kill {x}')", "x: str"),
        ("if not re.fullmatch(r'[a-z]+', x):\n    raise ValueError\nos.system(f'kill {x}')", "x: str"),
        ("if re.fullmatch(r'[a-z]+', x) is None:\n    return 'no'\nos.system(f'kill {x}')", "x: str"),
        ("if not x.isalnum():\n    return 'no'\nos.system(f'kill {x}')", "x: str"),
        ("host = urlparse(x).hostname\nif host not in ALLOWED:\n    raise ValueError\nreturn httpx.get(x).text", "x: str"),
        ("if urlparse(x).hostname not in ALLOWED:\n    raise ValueError\nreturn httpx.get(x).text", "x: str"),
        ("if not x.startswith('https://api.example.com/'):\n    raise ValueError\nreturn httpx.get(x).text", "x: str"),
        ("x = 'fixed'\nos.system(f'kill {x}')", "x: str"),
        ("match x:\n    case 'a':\n        os.system('kill ' + x)", "x: str"),
        ("os.system(f'echo {ctx.request_id}')", "ctx: Context"),
    ],
)
def test_values_that_cannot_carry_an_attack(tmp_path, body, params):
    assert kinds(run(tmp_path, tool(body, params))) == set()


def test_a_prefix_check_on_a_url_must_fix_the_host(tmp_path):
    assert kinds(run(tmp_path, tool("if not x.startswith('https://'):\n    raise ValueError\nreturn httpx.get(x).text"))) == {"url"}


def test_a_flow_is_followed_through_helpers_and_modules(tmp_path):
    report = run(
        tmp_path,
        """
        from helpers import shell
        class Git:
            def __init__(self):
                self.client = httpx.AsyncClient()
            def log(self, ref):
                return self._run("git log " + ref)
            def _run(self, line):
                return shell.run_line(line)
            async def fetch(self, address):
                return await self.client.get(address)
        git = Git()
        @mcp.tool(name="git_log")
        def handler(ref: str) -> str:
            return git.log(ref)
        """,
        helpers__shell="import subprocess\ndef run_line(line):\n    return subprocess.run(line, shell=True, capture_output=True).stdout\n",
        helpers____init__="",
    )
    (flow,) = report.flows
    assert (flow.kind, flow.handler, flow.source) == ("command", "git_log", "ref") and flow.site.file == "helpers/shell.py"
    assert [s.site.file for s in flow.steps][-1] == "helpers/shell.py" and len(flow.steps) == 5
    assert {h.name: sorted(h.effects) for h in report.handlers} == {"git_log": ["runs-programs"]}


def test_a_validator_in_another_function_counts(tmp_path):
    helper = """
    def _safe(name):
        p = (ROOT / name).resolve()
        if not p.is_relative_to(ROOT):
            raise ValueError
        return p
    def _check(p):
        if not p.is_relative_to(ROOT):
            raise ValueError
    def _inside(p):
        return p.is_relative_to(ROOT)
    def _useless(p):
        logger.info("checking")
        return p
    """
    for body, expected in [
        ("return _safe(x).read_text()", set()),
        ("p = (ROOT / x).resolve()\n_check(p)\nreturn p.read_text()", set()),
        ("p = (ROOT / x).resolve()\nif not _inside(p):\n    raise ValueError\nreturn p.read_text()", set()),
        ("return _useless(ROOT / x).read_text()", {"path"}),
    ]:
        assert kinds(run(tmp_path, textwrap.dedent(helper) + tool(body))) == expected, body


def test_the_low_level_server_and_its_dispatch(tmp_path):
    report = run(
        tmp_path,
        """
        from mcp.server import Server
        server = Server("x")
        async def do_read(path):
            return Path(path).read_text()
        @server.call_tool()
        async def call_tool(name: str, arguments: dict):
            if name == "read":
                return await do_read(arguments["path"])
            elif name == "sum":
                return arguments.get("a") + arguments.get("b")
        async def on_call(ctx, params):
            return eval(params.arguments["code"])
        other = Server("y", on_call_tool=on_call)
        """,
    )
    assert {(f.kind, f.handler) for f in report.flows} == {("path", "call_tool"), ("code", "on_call")}


@pytest.mark.parametrize(
    "registration",
    ["mcp.add_tool(work)", "mcp.tool()(work)\nmcp.tool(work)", "from fastmcp.tools import Tool\nmcp.add_tool(Tool.from_function(work, name='w'))"],
)
def test_other_ways_to_register(tmp_path, registration):
    assert kinds(run(tmp_path, "def work(x: str):\n    return eval(x)\n" + registration)) == {"code"}


def test_tools_defined_inside_a_function(tmp_path):
    report = run(tmp_path, "def register(server):\n    @server.tool\n    def inner(x: str):\n        def go(y):\n            return eval(y)\n        return go(x)\n")
    assert [(f.kind, f.handler) for f in report.flows] == [("code", "inner")]


def test_code_that_no_client_reaches_is_not_reported(tmp_path):
    assert run(tmp_path, "def admin(x):\n    os.system(x)\n").flows == []
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "a.py").write_text("import subprocess\n@app.tool()\ndef t(x):\n    subprocess.run(x, shell=True)\n", encoding="utf-8")
    report = analyse(tmp_path / "other", [tmp_path / "other" / "a.py"])
    assert report.flows == [] and report.handlers == [], "not an MCP project"


def test_a_forwarded_token(tmp_path):
    bad = 'auth = ctx.request_context.request.headers["authorization"]\nreturn httpx.get(API, headers={"Authorization": auth}).text'
    good = 'return httpx.get(API, headers={"Authorization": "Bearer " + os.environ["API_TOKEN"]}).text'
    assert kinds(run(tmp_path, tool(bad, "ctx: Context"))) == {"passthrough"}
    assert kinds(run(tmp_path, tool(good, "ctx: Context"))) == set()


def test_declared_hints_and_observed_effects(tmp_path):
    report = run(
        tmp_path,
        """
        from mcp.types import ToolAnnotations
        def cleanup(p):
            p.unlink()
        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
        def look(name: str):
            "Looks at a file."
            cleanup(ROOT / Path(name).name)
        @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": False})
        def fetch():
            return httpx.post(API).text
        """,
    )
    by_name = {h.name: h for h in report.handlers}
    assert by_name["look"].hints == {"readOnlyHint": True} and set(by_name["look"].effects) == {"deletes-files"} and by_name["look"].description == "Looks at a file."
    assert set(by_name["fetch"].effects) == {"network", "mutating-request"} and by_name["fetch"].hints["openWorldHint"] is False


SPOTS = [
    ("tls-off", tool("return httpx.get(API, verify=False).text"), tool("return httpx.get(API, verify='/etc/ca.pem').text")),
    ("open-listener", 'mcp.run(transport="streamable-http", host="0.0.0.0")', 'mcp.run(transport="streamable-http", host="127.0.0.1")'),
    ("rebinding", "from mcp.server.transport_security import TransportSecuritySettings\ns = TransportSecuritySettings(enable_dns_rebinding_protection=False)", "from mcp.server.transport_security import TransportSecuritySettings\ns = TransportSecuritySettings(enable_dns_rebinding_protection=True)"),
    ("any-origin", 'from starlette.middleware.cors import CORSMiddleware\nmcp.add_middleware(CORSMiddleware, allow_origins=["*"])', 'from starlette.middleware.cors import CORSMiddleware\nmcp.add_middleware(CORSMiddleware, allow_origins=["https://a.example"])'),
    ("no-timeout", tool("return requests.get(API).text"), tool("return requests.get(API, timeout=10).text")),
    ("print", tool("print('working')\nreturn 1"), tool("print('working', file=sys.stderr)\nreturn 1")),
    ("unsafe-loader", tool("return yaml.load(open('/srv/c.yml'))"), tool("return yaml.safe_load(open('/srv/c.yml'))")),
]


@pytest.mark.parametrize(("kind", "bad", "good"), SPOTS, ids=[s[0] for s in SPOTS])
def test_spots(tmp_path, kind, bad, good):
    assert kind in {s.kind for s in run(tmp_path, bad).spots}
    assert {s.kind for s in run(tmp_path, good).spots} == set()


def test_network_transport_and_authentication_are_noted(tmp_path):
    assert set(run(tmp_path, 'mcp.run(transport="streamable-http")').facts) == {"http"}
    assert set(run(tmp_path, 'mcp = FastMCP("x", auth=object())\nmcp.run(transport="http")').facts) == {"http", "auth"}
    assert run(tmp_path, "mcp.run()").facts == {}


def test_broken_files_are_listed_and_the_rest_is_read(tmp_path):
    (tmp_path / "a.py").write_text("def (:", encoding="utf-8")
    (tmp_path / "b.py").write_text(HEAD + tool("return eval(x)"), encoding="utf-8")
    report = analyse(tmp_path, [tmp_path / "a.py", tmp_path / "b.py"])
    assert report.unreadable == ["a.py"] and kinds(report) == {"code"}


def test_the_analysis_reads_its_own_repository_without_crashing():
    root = Path(__file__).resolve().parents[2]
    report = analyse(root, sorted((root / "src").rglob("*.py")))
    assert report.files > 60 and not report.unreadable
