"""Data-flow analysis of MCP servers written in Python, JavaScript or TypeScript.

Every function gets a summary in terms of its parameters: which of them reach a
dangerous call, which reach the return value, which are safe once it returned,
and what the function does to the outside. Summaries are applied at call sites
until nothing changes, so a flow is followed through helpers and modules. Only
flows that start at a parameter of a tool, resource or prompt handler are
reported, because that is the input a model, and whoever steers it, controls.

It follows values, not every possible behaviour: calls through dictionaries,
attributes set elsewhere and code built at run time are missed. It never
imports or executes what it reads. ``jsparse`` turns JavaScript into the same
kind of tree, and ``jslibs`` says what its library calls mean.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from permitlayer_platform.analysis import jslibs, jsparse
from permitlayer_platform.analysis.model import Flow, Handler, Report, Site, Spot, Step
from permitlayer_platform.redact import is_secret_name

Taint = dict[str, frozenset[str]]  # label -> what it was made safe for; "*" is everything
NONE: Taint = {}
ALL = frozenset({"*"})
SECRET_LABELS = ("ENV", "SECRET:", "AUTH")
MAX_ROUNDS = 6
SCRIPTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
MAX_STEPS = 12

SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "commands.getoutput", "pexpect.run"}
ARGV = {
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "asyncio.create_subprocess_exec",
    "anyio.run_process", "anyio.open_process", "trio.run_process", "os.execv", "os.execvp", "os.execve", "os.execl", "os.execlp", "os.spawnv", "os.spawnvp",
    "os.posix_spawn", "pexpect.spawn", "sh.Command", "os.startfile",
}  # fmt: skip
CODE = {"eval", "exec", "compile", "__import__", "importlib.import_module", "runpy.run_path", "runpy.run_module", "builtins.eval", "builtins.exec"}
TEMPLATE = {"jinja2.Template", "flask.render_template_string", "mako.template.Template", "jinja2.Environment.from_string", "jinja2.sandbox.Environment.from_string"}
DESERIALIZE = {
    "pickle.loads", "pickle.load", "pickle.Unpickler", "cPickle.loads", "dill.loads", "dill.load", "cloudpickle.loads", "cloudpickle.load", "marshal.loads",
    "marshal.load", "jsonpickle.decode", "yaml.unsafe_load", "yaml.full_load", "yaml.load", "yaml.load_all", "joblib.load", "shelve.open", "torch.load",
}  # fmt: skip
READ_PATH = {
    "open", "io.open", "codecs.open", "os.open", "os.listdir", "os.scandir", "os.walk", "aiofiles.open", "anyio.open_file", "zipfile.ZipFile", "tarfile.open",
    "PIL.Image.open", "fastapi.responses.FileResponse", "starlette.responses.FileResponse", "linecache.getlines", "numpy.load", "fileinput.input",
}  # fmt: skip
WRITE_PATH = {
    "os.makedirs", "os.mkdir", "os.rename", "os.replace", "os.chmod", "os.symlink", "os.link", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree",
    "shutil.move", "os.truncate",
}  # fmt: skip
DELETE_PATH = {"os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree"}
PATH_METHODS = {
    "read_text": "reads-files", "read_bytes": "reads-files", "write_text": "writes-files", "write_bytes": "writes-files", "unlink": "deletes-files",
    "rmdir": "deletes-files",
}  # fmt: skip
PATH_TYPED = {
    "open": "reads-files", "iterdir": "reads-files", "glob": "reads-files", "rglob": "reads-files", "mkdir": "writes-files", "touch": "writes-files",
    "rename": "writes-files", "replace": "writes-files", "symlink_to": "writes-files",
}  # fmt: skip
HTTP_TYPES = {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "urllib3.PoolManager", "httpx2.Client", "httpx2.AsyncClient"}
HTTP_VERBS = {"get", "head", "options", "post", "put", "patch", "delete", "request", "stream", "ws_connect"}
HTTP_CALLS = {"urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve", "aiohttp.request", "requests.request", "websockets.connect", "pandas.read_html"}
SQL_METHODS = {"execute", "executemany", "executescript", "exec_driver_sql", "raw", "fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one", "read_sql", "read_sql_query", "text"}
SQL_MODULES = (
    "sqlite3", "aiosqlite", "psycopg", "psycopg2", "asyncpg", "mysql", "pymysql", "MySQLdb", "aiomysql", "sqlalchemy", "sqlmodel", "duckdb", "snowflake", "clickhouse",
    "clickhouse_connect", "clickhouse_driver", "pyodbc", "oracledb", "cx_Oracle", "databases", "trino", "google.cloud.bigquery", "pymssql", "redshift_connector",
)  # fmt: skip
CLEAN_ALL = {"int", "float", "bool", "len", "uuid.UUID", "hash", "ord", "round", "abs", "datetime.date.fromisoformat", "datetime.datetime.fromisoformat", "ipaddress.ip_address", "isinstance", "sum"}
CLEANERS = {
    "shlex.quote": ("command", "argument"), "pipes.quote": ("command", "argument"), "os.path.basename": ("path",), "ntpath.basename": ("path",),
    "werkzeug.utils.secure_filename": ("path",), "urllib.parse.quote": ("url", "path"), "urllib.parse.quote_plus": ("url", "path"), "re.escape": (),
    "urllib.parse.urlencode": ("url",), "slugify.slugify": ("*",), "hashlib.sha256": ("*",), "hashlib.md5": ("*",), "hashlib.sha1": ("*",),
    "werkzeug.security.safe_join": ("path",), "flask.safe_join": ("path",), "ast.literal_eval": (),
}  # fmt: skip
STRING_CALLS = {"str", "repr", "dict", "list", "tuple", "set", "sorted", "json.dumps", "format", "bytes", "map", "zip", "enumerate", "reversed", "vars", "pprint.pformat", "next", "iter", "filter"}
RESOLVERS = {"os.path.realpath", "os.path.abspath", "os.path.normpath"}
PARSERS = {"urllib.parse.urlparse", "urllib.parse.urlsplit", "socket.gethostbyname", "yarl.URL", "httpx.URL", "ipaddress.ip_address"}
TRUSTED_NAME = re.compile(r"(?i)(?:^|_)(?:valid|validate|validated|safe|sanitize|sanitise|allowed?|check|verify|permitted|within|inside|contain|ensure|authorize|is_sub)")
EXPOSED_HOSTS = ("0.0.0.0", "::", "")
NETWORK_TRANSPORTS = ("http", "sse", "streamable-http", "streamable_http", "streamablehttp")
AUTH_CALL = re.compile(r"(?i)(?:^|[._])(?:\w*auth(?!or)\w*|jwt\w*|\w*verify_?(?:access_?)?token\w*|passport\w*)")
AUTH_WORDS = re.compile(r"(?i)auth|token_?verif|api_?key|bearer|oauth|jwt|introspect|require_scope")


@dataclass(frozen=True)
class V:
    """An abstract value: where it comes from, and the little about its content that decides whether it is dangerous."""

    t: Taint = field(default_factory=dict)
    head: Taint = field(default_factory=dict)  # taint of its beginning: the host of a URL, the program of a command
    whole: bool = False  # exactly an input, with nothing fixed around it
    text: str | None = None  # the constant, when it is one
    prefix: str = ""  # constant text at its beginning
    items: tuple["V", ...] | None = None  # for a list whose content is known
    fields: tuple[tuple[str, "V"], ...] | None = None  # for a dictionary with constant keys
    type: str | None = None
    resolved: bool = False  # a path with links and ".." resolved
    of: frozenset[str] = frozenset()  # variables it was parsed from: checking the host of a URL checks the URL
    call: str | None = None  # set for a reference to a function


EMPTY = V()


def join_taint(*taints: Taint) -> Taint:
    out: Taint = {}
    for taint in taints:
        for label, cleaned in taint.items():
            out[label] = out[label] & cleaned if label in out else cleaned
    return out


def cleaned(taint: Taint, what: Iterable[str]) -> Taint:
    extra = frozenset(what)
    return {label: done | extra for label, done in taint.items()} if extra else taint


def settle(taint: Taint, resolved: bool) -> Taint:
    """A helper that checks a path it was given proves something only if the path was resolved before: decided per call."""
    return {label: (done - {"path~"}) | {"path" if resolved else "path?"} if "path~" in done else done for label, done in taint.items()}


def live(taint: Taint, kind: str) -> Taint:
    """The labels that are still dangerous for *kind*."""
    return {label: done for label, done in taint.items() if "*" not in done and kind not in done}


def join(a: V, b: V) -> V:
    if a is b:
        return a
    return V(
        join_taint(a.t, b.t), join_taint(a.head, b.head), a.whole or b.whole, a.text if a.text == b.text else None, a.prefix if a.prefix == b.prefix else "",
        a.items if a.items == b.items else None, a.fields if a.fields == b.fields else None, a.type or b.type, a.resolved and b.resolved, a.of | b.of, a.call or b.call,
    )  # fmt: skip


Env = dict[str, V]


def join_env(a: Env | None, b: Env | None) -> Env | None:
    if a is None or b is None:
        return b if a is None else a
    return {name: join(a.get(name, EMPTY), b.get(name, EMPTY)) for name in a.keys() | b.keys()}


@dataclass
class Hit:
    kind: str
    sink: str
    site: Site
    labels: Taint
    whole: bool
    steps: tuple[Step, ...]
    head: bool  # depends on the beginning of the value only
    weak: str = ""


@dataclass
class Summary:
    hits: dict[tuple[str, str, int], Hit] = field(default_factory=dict)
    returns: V = EMPTY
    cleans: dict[str, frozenset[str]] = field(default_factory=dict)  # parameters that are safe once it returned
    true_cleans: dict[str, frozenset[str]] | None = None  # … once it returned something true
    effects: dict[str, Site] = field(default_factory=dict)

    def key(self) -> Any:
        return (
            {k: (sorted(h.labels), h.whole) for k, h in self.hits.items()}, sorted((k, sorted(v)) for k, v in self.returns.t.items()), self.returns.whole,
            sorted(self.returns.head), sorted((k, sorted(v)) for k, v in self.cleans.items()), sorted(self.effects),
            None if self.true_cleans is None else sorted((k, sorted(v)) for k, v in self.true_cleans.items()),
        )  # fmt: skip


@dataclass
class Function:
    id: str  # "pkg.module:Class.name"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    module: "Module"
    owner: str | None  # class name
    outer: "Function | None" = None
    summary: Summary = field(default_factory=Summary)
    captured: set[str] = field(default_factory=set)  # variables of the enclosing function that it reads
    closed: set[str] = field(default_factory=set)  # fields of its first parameter that a schema limits to harmless values
    _bound: set[str] | None = None

    @property
    def params(self) -> list[ast.arg]:
        a = self.node.args
        return [*a.posonlyargs, *a.args, *a.kwonlyargs, *([a.vararg] if a.vararg else []), *([a.kwarg] if a.kwarg else [])]

    @property
    def bound(self) -> set[str]:
        """Names that are its own: parameters, and what it assigns outside of nested functions."""
        if self._bound is None:
            names = {a.arg for a in self.params}
            pending: list[ast.AST] = list(self.node.body)
            while pending:
                node = pending.pop()
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(node.name)
                    continue
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    names.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    names.add(node.name)
                pending.extend(ast.iter_child_nodes(node))
            self._bound = names
        return self._bound


@dataclass
class Module:
    name: str
    file: str
    tree: ast.Module
    lines: list[str]
    imports: dict[str, str] = field(default_factory=dict)
    functions: dict[str, Function] = field(default_factory=dict)  # by qualified name inside the module
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    attributes: dict[str, V] = field(default_factory=dict)  # "Class.attr" -> what __init__ gave it
    env: Env = field(default_factory=dict)
    script: bool = False  # JavaScript or TypeScript

    def site(self, node: ast.AST) -> Site:
        line = getattr(node, "lineno", 1)
        return Site(self.file, line, self.lines[line - 1].strip()[:240] if 0 < line <= len(self.lines) else "")


class Project:
    """All modules below one directory."""

    def __init__(self, root: Path, files: list[Path]) -> None:
        self.root = root
        self.report = Report("python")
        self.modules: dict[str, Module] = {}
        self.functions: dict[str, Function] = {}
        self.spots: dict[tuple[str, str, int], Spot] = {}
        for path in files:
            self._load(path)
        for module in self.modules.values():
            self._module_scope(module)

    def _load(self, path: Path) -> None:
        relative = path.relative_to(self.root).as_posix()
        script = path.suffix.lower() in SCRIPTS
        try:
            source = path.read_bytes()
            if script:
                tree, dropped = jsparse.parse(source.decode("utf-8", "replace"), relative)
                if dropped:
                    self.report.facts["dropped"] = self.report.facts.get("dropped", 0) + dropped
            else:
                tree = ast.parse(source, filename=relative)
        except (SyntaxError, ValueError, RecursionError, MemoryError, OSError):
            self.report.unreadable.append(relative)
            return
        lines = source.decode("utf-8", "replace").splitlines()
        self.report.files += 1
        self.report.lines += len(lines)
        parts = list(PurePosixPath(relative).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        parts = jsparse.strip_source_root(parts) if script else parts[1:] if parts[:1] == ["src"] else parts
        module = Module(".".join(parts), relative, tree, lines, script=script)
        self.modules[module.name] = module
        package = parts if relative.endswith("__init__.py") else parts[:-1]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    module.imports[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                base = package[: len(package) - (node.level - 1)] if node.level else []
                source_name = ".".join([*base, *([node.module] if node.module else [])])
                for alias in node.names:
                    module.imports[alias.asname or alias.name] = f"{source_name}.{alias.name}" if source_name else alias.name
        self._collect(module, tree.body, "", None, None)

    def _collect(self, module: Module, body: list[ast.stmt], prefix: str, owner: str | None, outer: Function | None) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{node.name}"
                function = Function(f"{module.name}:{name}", node, module, owner, outer)
                module.functions[name] = self.functions[function.id] = function
                self._collect(module, node.body, f"{name}.", None, function)
            elif isinstance(node, ast.ClassDef):
                module.classes[node.name] = node
                self._collect(module, node.body, f"{prefix}{node.name}.", node.name, outer)
            elif isinstance(node, (ast.If, ast.With, ast.AsyncWith, ast.Try, ast.For, ast.While)):
                for block in ("body", "orelse", "finalbody"):
                    self._collect(module, getattr(node, block, []), prefix, owner, outer)

    def _module_scope(self, module: Module) -> None:
        runner = Runner(self, module, None)
        module.env = runner.block([s for s in module.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], {}) or {}
        for name, function in module.functions.items():
            if name.endswith(".__init__") and function.owner:
                env = Runner(self, module, function).block(function.node.body, {}) or {}
                for key, value in env.items():
                    if key.startswith("self."):
                        module.attributes[f"{function.owner}.{key[5:]}"] = replace(value, t={}, head={}, whole=False)

    # -- running -------------------------------------------------------------------------

    def solve(self) -> None:
        for _ in range(MAX_ROUNDS):
            changed = False
            for function in self.functions.values():
                before = function.summary.key()
                function.summary = Runner(self, function.module, function).summarise()
                changed |= function.summary.key() != before
            if not changed:
                return

    def find(self, module: Module, dotted: str, owner: str | None = None, outer: Function | None = None) -> Function | None:
        """The project function that *dotted* means in *module*."""
        if outer is not None:  # a function defined inside the calling one, or beside it
            scope: Function | None = outer
            while scope is not None:
                qualified = scope.id.split(":", 1)[1]
                if f"{qualified}.{dotted}" in module.functions:
                    return module.functions[f"{qualified}.{dotted}"]
                scope = scope.outer
        if dotted.startswith("self.") and owner:
            return module.functions.get(f"{owner}.{dotted[5:]}")
        if dotted in module.functions:
            return module.functions[dotted]
        head, _, tail = dotted.rpartition(".")
        while head:
            if head in self.modules:
                found = self.modules[head].functions.get(tail)
                if found or tail in self.modules[head].functions:
                    return found
                again = self.modules[head].imports.get(tail)  # re-exported by a package
                return self.find(self.modules[head], again) if again and again != dotted else None
            head, _, more = head.rpartition(".")
            tail = f"{more}.{tail}"
        return None

    def spot(self, kind: str, site: Site, note: str = "") -> None:
        self.spots.setdefault((kind, site.file, site.line), Spot(kind, site, note))


class Runner:
    """Executes one function on abstract values."""

    def __init__(self, project: Project, module: Module, function: Function | None) -> None:
        self.project = project
        self.module = module
        self.function = function
        self.owner = function.owner if function else None
        self.summary = Summary()
        self.returned: list[V] = []
        self.exits: list[Env] = []
        self.truths: list[dict[str, frozenset[str]]] = []
        self.loops: list[list[Env]] = []  # states at break and continue, per open loop

    def summarise(self) -> Summary:
        assert self.function
        env: Env = {}
        for arg in self.function.params:
            if arg.arg in ("self", "cls"):
                continue
            label: Taint = {f"p:{arg.arg}": ALL if _closed_type(arg.annotation) else frozenset()}
            env[arg.arg] = V(label, label, True, type=_known_type(self.dotted(arg.annotation) if arg.annotation else None))
        parameters = set(env)
        end = self.block(self.function.node.body, env)
        if end is not None:
            self.exits.append(end)
            self.returned.append(EMPTY)
        result = EMPTY
        for value in self.returned:
            result = join(result, value)
        self.summary.returns = result
        annotations = {a.arg: a.annotation for a in self.function.params}
        for name in parameters | self.function.captured:
            states = [exit_.get(name, EMPTY).t.get(f"p:{name}") for exit_ in self.exits]
            if states and all(s for s in states):
                common = frozenset.intersection(*[s for s in states if s is not None])
                if common and not _closed_type(annotations.get(name)):
                    self.summary.cleans[name] = common
        if self.truths:
            names = set.intersection(*[set(t) for t in self.truths])
            self.summary.true_cleans = {n: frozenset.intersection(*[t[n] for t in self.truths]) for n in names}
        return self.summary

    # -- names ---------------------------------------------------------------------------

    def _captured_name(self, name: str) -> V | None:
        """A variable of an enclosing function. It counts as a parameter that every caller fills in from its own state."""
        scope = self.function.outer if self.function and name not in self.function.bound else None
        while scope is not None:
            if name in scope.bound and f"{scope.id.split(':', 1)[1]}.{name}" not in self.module.functions:
                self.function.captured.add(name)  # type: ignore[union-attr]
                label: Taint = {f"p:{name}": frozenset()}
                return V(label, label, True)
            scope = scope.outer
        return None

    def _reference(self, node: ast.AST, env: Env) -> Function | None:
        """The project function that an expression refers to without calling it."""
        if isinstance(node, (ast.Name, ast.Attribute)):
            dotted = self.dotted(node)
            if dotted and dotted not in env:
                return self.project.find(self.module, dotted, self.owner or self._enclosing_class(), self.function)
        return None

    def dotted(self, node: ast.AST | None) -> str | None:
        """``subprocess.run`` for whatever the code calls it."""
        if isinstance(node, ast.Name):
            return self.module.imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def effect(self, name: str, node: ast.AST) -> None:
        self.summary.effects.setdefault(name, self.module.site(node))

    def hit(self, kind: str, sink: str, node: ast.AST, value: V, *, head: bool = False, weak: str = "") -> None:
        labels = {k: v for k, v in live(value.head if head else value.t, kind).items() if k.startswith("p:") or kind in ("returned", "logged", "passthrough")}
        if not labels:
            return
        if not weak and any(f"{kind}?" in done or f"{kind}~" in done for done in labels.values()):
            weak = "A check exists, but it does not cover every case."
        site = self.module.site(node)
        self.summary.hits.setdefault((kind, site.file, site.line), Hit(kind, sink, site, labels, value.whole, (Step(site, f"reaches {sink}"),), head, weak))

    # -- statements ----------------------------------------------------------------------

    def block(self, body: list[ast.stmt], env: Env | None) -> Env | None:
        """Run statements in order. None means that control never gets past them."""
        for statement in body:
            if env is None:
                return None
            env = self.statement(statement, env)
        return env

    def statement(self, node: ast.stmt, env: Env) -> Env | None:
        if isinstance(node, ast.Assign):
            value = self.ev(node.value, env)
            for target in node.targets:
                self.assign(target, value, env, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            self.assign(node.target, self.ev(node.value, env), env, node.value)
        elif isinstance(node, ast.AugAssign):
            combined = self.add(self.ev(node.target, env), self.ev(node.value, env))
            self.assign(node.target, combined, env, node.value)
        elif isinstance(node, ast.Expr):
            self.ev(node.value, env)
            self._statement_guard(node.value, env)
        elif isinstance(node, ast.Return):
            value = self.ev(node.value, env) if node.value else EMPTY
            self.returned.append(value)
            self.exits.append(env)
            self._returned(node, value)
            if node.value is not None and not (isinstance(node.value, ast.Constant) and not node.value.value):
                true, _ = self.guards(node.value, env)
                self.truths.append({n: c for n, c in true.items() if n in env})
            return None
        elif isinstance(node, ast.If):
            self.ev(node.test, env)
            true, false = self.guards(node.test, env)
            return join_env(self.block(node.body, self.apply(env, true)), self.block(node.orelse, self.apply(env, false)))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            items = self.ev(node.iter, env)
            for _ in range(2):
                inner = dict(env)
                self.assign(node.target, replace(items, items=None, fields=None), inner, node.iter)
                env = self._loop(node.body, env, inner)
            return self.block(node.orelse, env)
        elif isinstance(node, ast.While):
            self.ev(node.test, env)
            true, false = self.guards(node.test, env)
            for _ in range(2):
                env = self._loop(node.body, env, self.apply(env, true))
            forever = isinstance(node.test, ast.Constant) and bool(node.test.value) and not any(isinstance(n, ast.Break) for n in ast.walk(node))
            return None if forever else self.block(node.orelse, self.apply(env, false))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.ev(item.context_expr, env)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value, env, item.context_expr)
            return self.block(node.body, env)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            after = self.block(node.body, dict(env))
            if after is not None:
                after = self.block(node.orelse, after)
            for handler in node.handlers:
                inner = dict(join_env(env, after) or env)
                if handler.name:
                    inner[handler.name] = V(type="exception")
                after = join_env(after, self.block(handler.body, inner))
            if node.finalbody:
                final = self.block(node.finalbody, after if after is not None else dict(env))
                return final if after is not None else None
            return after
        elif isinstance(node, ast.Match):
            subject = self.ev(node.subject, env)
            outcome: Env | None = None if any(_wildcard(c.pattern) for c in node.cases) else dict(env)
            breakable = getattr(node, "breakable", False)  # a JavaScript switch
            if breakable:
                self.loops.append([])
            for case in node.cases:
                inner = dict(env)
                for name in _captured(case.pattern):
                    inner[name] = replace(subject, items=None, text=None)
                if isinstance(node.subject, ast.Name) and isinstance(case.pattern, ast.MatchValue):
                    inner = self.apply(inner, {node.subject.id: ALL})
                if case.guard is not None:
                    self.ev(case.guard, inner)
                outcome = join_env(outcome, self.block(case.body, inner))
            for state in self.loops.pop() if breakable else []:
                outcome = join_env(outcome, state)
            return outcome
        elif isinstance(node, ast.Assert):
            self.ev(node.test, env)
            return self.apply(env, self.guards(node.test, env)[0])
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self.ev(node.exc, env)
            return None
        elif isinstance(node, (ast.Continue, ast.Break)):
            if self.loops:
                self.loops[-1].append(env)
            return None
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    env.pop(target.id, None)
        return env

    def _loop(self, body: list[ast.stmt], before: Env, inner: Env) -> Env:
        self.loops.append([])
        after = join_env(before, self.block(body, inner))
        for state in self.loops.pop():
            after = join_env(after, state)
        return after or before

    def assign(self, target: ast.expr, value: V, env: Env, origin: ast.expr) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, ast.Attribute):
            name = self.dotted(target)
            if name:
                env[name] = value
            if target.attr in ("verify_mode", "check_hostname", "verify"):
                if value.text == "False" or self.dotted(origin) in ("ssl.CERT_NONE",):
                    self.project.spot("tls-off", self.module.site(target), f"{target.attr} is switched off")
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, element in enumerate(target.elts):
                part = value.items[i] if value.items and i < len(value.items) else replace(value, items=None, fields=None)
                self.assign(element.value if isinstance(element, ast.Starred) else element, part, env, origin)
        elif isinstance(target, ast.Subscript):
            name = self.dotted(target.value)
            if name:
                old = env.get(name, EMPTY)
                env[name] = replace(old, t=join_taint(old.t, value.t), items=None, fields=None)

    # -- checks --------------------------------------------------------------------------

    def apply(self, env: Env, guard: dict[str, frozenset[str]]) -> Env:
        env = dict(env)
        for name, what in guard.items():
            if name in env:
                value = env[name]
                env[name] = replace(value, t=cleaned(value.t, what), head=cleaned(value.head, what))
                for parent in value.of:
                    if parent in env:
                        env[parent] = replace(env[parent], t=cleaned(env[parent].t, what), head=cleaned(env[parent].head, what))
        return env

    def guards(self, test: ast.expr, env: Env) -> tuple[dict[str, frozenset[str]], dict[str, frozenset[str]]]:
        """What is known to be safe when *test* holds, and when it does not."""
        nothing: dict[str, frozenset[str]] = {}
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            true, false = self.guards(test.operand, env)
            return false, true
        if isinstance(test, ast.BoolOp):
            pairs = [self.guards(v, env) for v in test.values]
            merged: dict[str, frozenset[str]] = {}
            for pair in pairs:
                for name, what in pair[0 if isinstance(test.op, ast.And) else 1].items():
                    merged[name] = merged.get(name, frozenset()) | what
            return (merged, nothing) if isinstance(test.op, ast.And) else (nothing, merged)
        if isinstance(test, ast.Await):
            return self.guards(test.value, env)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, op, right = test.left, test.ops[0], test.comparators[0]
            names = self._roots(left)
            if isinstance(op, (ast.In, ast.NotIn)):
                if isinstance(left, ast.Constant):  # ".." in path: says nothing about an absolute path
                    weak = {n: frozenset({"path?"}) for n in self._roots(right)} if left.value in ("..", "../", "/", "\\") else nothing
                    return (nothing, weak) if isinstance(op, ast.In) else (weak, nothing)
                known = self.ev(right, env)
                found = {n: ALL for n in names} if not live(known.t, "") else nothing
                return (found, nothing) if isinstance(op, ast.In) else (nothing, found)
            if isinstance(op, (ast.Eq, ast.NotEq)):
                common = [n for call in ast.walk(test) if isinstance(call, ast.Call) and (self.dotted(call.func) or "").endswith(("commonpath", "commonprefix")) for n in self._roots(call)]
                if common:
                    found = {n: frozenset({"path"}) for n in common}
                elif isinstance(right, ast.Constant) or not live(self.ev(right, env).t, ""):
                    found = {n: ALL for n in names}
                else:
                    found = nothing
                return (found, nothing) if isinstance(op, ast.Eq) else (nothing, found)
            if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(right, ast.Constant) and right.value is None and isinstance(left, ast.Call):
                matched, _ = self.guards(left, env)  # re.fullmatch(…) is None
                return (nothing, matched) if isinstance(op, ast.Is) else (matched, nothing)
            return nothing, nothing
        if isinstance(test, ast.NamedExpr):
            return self.guards(test.value, env)
        if not isinstance(test, ast.Call):
            return nothing, nothing
        dotted = self.dotted(test.func) or ""
        if self.module.script and dotted == "Boolean" and test.args:
            return self.guards(test.args[0], env)
        if dotted in ("any", "all", "bool") and test.args:
            inner = test.args[0]
            return self.guards(inner.elt if isinstance(inner, (ast.GeneratorExp, ast.ListComp)) else inner, env)[0], nothing
        if dotted in ("re.fullmatch", "re.match", "re.search") and len(test.args) >= 2:
            pattern = test.args[0].value if isinstance(test.args[0], ast.Constant) else self.ev(test.args[0], env).text or ""
            anchored = dotted == "re.fullmatch" or (isinstance(pattern, str) and pattern.endswith(("$", "\\Z")) and (dotted == "re.match" or pattern.startswith(("^", "\\A"))))
            return {n: ALL for n in self._roots(test.args[1])} if anchored else {n: _weak() for n in self._roots(test.args[1])}, nothing
        if dotted == "isinstance" and len(test.args) == 2:
            kinds = {self.dotted(k) for k in (test.args[1].elts if isinstance(test.args[1], ast.Tuple) else [test.args[1]])}
            return ({n: ALL for n in self._roots(test.args[0])} if kinds <= {"int", "float", "bool"} else nothing), nothing
        if isinstance(test.func, ast.Attribute):
            receiver, method = test.func.value, test.func.attr
            names = self._roots(receiver)
            if method == "is_relative_to":
                return self._contained(self.ev(receiver, env), names), nothing
            if method in ("isdigit", "isalnum", "isnumeric", "isdecimal", "isidentifier", "isalpha"):
                return {n: ALL for n in names}, nothing
            if method in ("fullmatch", "match", "search"):
                return {n: ALL if method == "fullmatch" else _weak() | {"command", "argument", "path", "sql", "url"} for a in test.args for n in self._roots(a)}, nothing
            if method == "startswith" and test.args:
                start = self.ev(test.args[0], env)
                if start.text is not None and "://" in start.text:
                    fixed = re.match(r"[a-z]+://[^/]+/", start.text)
                    return {n: frozenset({"url"}) if fixed else frozenset() for n in names}, nothing
                if start.text == "-":
                    return nothing, {n: frozenset({"argument"}) for n in names}
                if start.text in ("..", "../") and self.ev(receiver, env).type == "relative-path":
                    return nothing, {n: frozenset({"path"}) for n in names}
                return self._contained(self.ev(receiver, env), names), nothing
        target = self._callee(test)
        if target is not None:
            safe = target.summary.true_cleans or {}
            found = {}
            for name, argument in self._bind(target, test).items():
                if name in safe:
                    what = settle({"": safe[name]}, self.ev(argument, env).resolved)[""]
                    found |= {n: what for n in self._roots(argument)}
            return found, nothing
        if TRUSTED_NAME.search(dotted.rsplit(".", 1)[-1]):  # a library's check that this analysis cannot see into
            return {n: ALL for a in test.args for n in self._roots(a)}, nothing
        return nothing, nothing

    def _statement_guard(self, node: ast.expr, env: Env) -> None:
        """A call on its own line that raises when a value is not acceptable."""
        call = node.value if isinstance(node, ast.Await) else node
        if not isinstance(call, ast.Call):
            return
        found: dict[str, frozenset[str]] = {}
        if isinstance(call.func, ast.Attribute) and call.func.attr == "relative_to":
            found = self._contained(self.ev(call.func.value, env), self._roots(call.func.value))
        else:
            target = self._callee(call)
            if target is not None:
                for name, argument in self._bind(target, call).items():
                    if name in target.summary.cleans:
                        what = settle({"": target.summary.cleans[name]}, self.ev(argument, env).resolved)[""]
                        found |= {n: what for n in self._roots(argument)}
            elif TRUSTED_NAME.search((self.dotted(call.func) or "").rsplit(".", 1)[-1]):
                found = {n: ALL for a in call.args for n in self._roots(a)}
        env.update(self.apply(env, found))

    @staticmethod
    def _contained(value: V, names: set[str]) -> dict[str, frozenset[str]]:
        """What a prefix or parent check proves: all of it for a resolved path, little for one that may still hold ".."."""
        own_parameter = value.whole and len(value.t) == 1 and next(iter(value.t)).startswith("p:")
        return {n: frozenset({"path" if value.resolved else "path~" if own_parameter else "path?"}) for n in names}

    def _roots(self, node: ast.AST) -> set[str]:
        """Variables that *node* reads, leaving out the functions it calls."""
        called = {id(n.func) for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and id(n) not in called and n.id not in self.module.imports}
        return names | {d for n in ast.walk(node) if isinstance(n, ast.Attribute) and (d := self.dotted(n)) and d.startswith("self.")}

    # -- expressions ---------------------------------------------------------------------

    def add(self, left: V, right: V) -> V:
        """Concatenation of strings or lists."""
        if left.items is not None and right.items is not None:
            return replace(_mix(left, right), items=left.items + right.items, head=left.items[0].t if left.items else right.head)
        if left.items is not None:
            return replace(_mix(left, right), items=(*left.items, replace(right, whole=False)), head=left.items[0].t if left.items else right.t)
        text = left.text + right.text if left.text is not None and right.text is not None else None
        if left.text is not None:
            prefix = left.text + right.prefix if right.text is None else (text or "")
            head = NONE if _fixed_host(left.text) else right.head
        else:
            prefix, head = left.prefix, left.head
        return V(join_taint(left.t, right.t), head, False, text, prefix, None, left.type if left.type == "pathlib.Path" else None)

    def ev(self, node: ast.AST | None, env: Env) -> V:
        if node is None:
            return EMPTY
        if isinstance(node, ast.Constant):
            text = node.value if isinstance(node.value, str) else str(node.value)
            return V(text=text, prefix=text if isinstance(node.value, str) else "")
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            captured = self._captured_name(node.id)
            if captured is not None:
                env[node.id] = captured
                return captured
            value = self.module.env.get(node.id)
            if value is None:
                dotted = self.module.imports.get(node.id, node.id)
                value = V(call=dotted)
                home, _, name = dotted.rpartition(".")
                if home in self.project.modules:
                    value = self.project.modules[home].env.get(name, value)
            return replace(value, t={k: v for k, v in value.t.items() if not k.startswith("p:")})
        if isinstance(node, ast.Attribute):
            return self._attribute(node, env)
        if isinstance(node, ast.Subscript):
            return self._subscript(node, env)
        if isinstance(node, ast.JoinedStr):
            result = V(text="")
            for part in node.values:
                piece = self.ev(part.value if isinstance(part, ast.FormattedValue) else part, env)
                if isinstance(part, ast.FormattedValue):
                    piece = replace(piece, text=None, items=None)
                result = replace(piece, text=None) if result.text == "" and isinstance(part, ast.FormattedValue) else self.add(result, piece)
            return replace(result, type=None)
        if isinstance(node, ast.BinOp):
            left, right = self.ev(node.left, env), self.ev(node.right, env)
            if isinstance(node.op, ast.Add):
                return self.add(left, right)
            if isinstance(node.op, ast.Div) and (left.type == "pathlib.Path" or right.type == "pathlib.Path"):
                return V(join_taint(left.t, right.t), left.head, False, type="pathlib.Path")
            if isinstance(node.op, ast.Mod) and left.text is not None:
                return self._formatted(left.text, right)
            return replace(_mix(left, right), items=None)
        if isinstance(node, ast.BoolOp):
            values = [self.ev(v, env) for v in node.values]
            result = values[0]
            for value in values[1:]:
                result = join(result, value)
            return result
        if isinstance(node, ast.IfExp):
            self.ev(node.test, env)
            true, false = self.guards(node.test, env)
            return join(self.ev(node.body, self.apply(env, true)), self.ev(node.orelse, self.apply(env, false)))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items: list[V] = []
            for element in node.elts:
                value = self.ev(element.value if isinstance(element, ast.Starred) else element, env)
                if isinstance(element, ast.Starred):
                    items.extend(value.items if value.items is not None else (replace(value, whole=True),))
                else:
                    items.append(value)
            return V(join_taint(*[i.t for i in items]), items[0].t if items else {}, False, items=tuple(items))
        if isinstance(node, ast.Dict):
            pairs = [(k.value if isinstance(k, ast.Constant) else None, self.ev(v, env)) for k, v in zip(node.keys, node.values)]
            for key in node.keys:
                if key is not None and not isinstance(key, ast.Constant):
                    pairs.append((None, self.ev(key, env)))
            fields = tuple((str(k), v) for k, v in pairs if k is not None) if all(k is not None for k in node.keys) else None
            for k, v in pairs:
                if k is None and v.fields is not None and fields is None:  # {**known, "x": 1}
                    fields = tuple((str(n), w) for n, w in [*v.fields, *((n, w) for n, w in pairs if n is not None)])
            return V(join_taint(*[v.t for _, v in pairs]), fields=fields)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for generator in node.generators:
                self.assign(generator.target, replace(self.ev(generator.iter, inner), items=None), inner, generator.iter)
                for condition in generator.ifs:
                    self.ev(condition, inner)
                    inner = self.apply(inner, self.guards(condition, inner)[0])
            if isinstance(node, ast.DictComp):
                return V(join_taint(self.ev(node.key, inner).t, self.ev(node.value, inner).t))
            value = self.ev(node.elt, inner)
            return V(value.t, value.head)
        if isinstance(node, ast.Await):
            return self.ev(node.value, env)
        if isinstance(node, ast.NamedExpr):
            value = self.ev(node.value, env)
            self.assign(node.target, value, env, node.value)
            return value
        if isinstance(node, ast.Call):
            return self._call(node, env)
        if isinstance(node, (ast.Compare, ast.UnaryOp)):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.ev(child, env)
            return EMPTY
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            value = self.ev(node.value, env)
            self.returned.append(value)
            self._returned(node, value)
            return EMPTY
        if isinstance(node, ast.Lambda):
            inner = {**env, **{a.arg: EMPTY for a in node.args.args}}
            self.ev(node.body, inner)
            return EMPTY
        return EMPTY

    def _formatted(self, template: str, value: V) -> V:
        start = re.split(r"%[sdr(]|\{", template, maxsplit=1)[0]
        return V(value.t, NONE if _fixed_host(start) else value.t, False, prefix=start)

    def _attribute(self, node: ast.Attribute, env: Env) -> V:
        dotted = self.dotted(node)
        if dotted == "os.environ" or (self.module.script and dotted == "process.env"):
            self.effect("reads-environment", node)
            return V({"ENV": frozenset()}, {}, type="os.environ")
        if dotted and dotted in env:
            return env[dotted]
        if dotted and dotted.startswith("self.") and self.owner:
            return self.module.attributes.get(f"{self.owner}.{dotted[5:]}", V(call=dotted))
        base = self.ev(node.value, env)
        if self.module.script:
            if base.type == "os.environ":
                return self._variable(node.attr)
            if base.type == "request.headers":
                return V({"AUTH": frozenset()}) if node.attr == "authorization" else V(base.t)
            if node.attr == "length":
                return EMPTY
            if node.attr == "shape" and base.type == "zod.object":
                return base
            if dotted and dotted.endswith("authInfo.token"):
                return V({"AUTH": frozenset()})
            limited = self._field(node.value, base, node.attr)
            if limited is not None:
                return limited
        if base.type == "pathlib.Path":
            if node.attr in ("name", "stem", "suffix"):
                return V(cleaned(base.t, ("path",)), cleaned(base.head, ("path",)))
            if node.attr in ("parent", "parents"):
                return replace(base, whole=False)
        if node.attr in ("hostname", "netloc", "host", "scheme", "port", "path"):
            return replace(base, whole=False)
        if node.attr in ("headers", "authorization") and re.search(r"(?i)req(?:uest)?\b|request|ctx|context|scope", dotted or ast.unparse(node.value)[:80]):
            return V(base.t, {}, type="request.headers")
        if base.t or base.type:
            return replace(base, items=None, fields=None, text=None, prefix="", type=None if base.type in ("os.environ",) else base.type)
        return V(call=dotted)

    def _subscript(self, node: ast.Subscript, env: Env) -> V:
        base = self.ev(node.value, env)
        index = self.ev(node.slice, env)
        if base.type == "os.environ":
            return self._variable(index.text)
        if base.type == "request.headers":
            return V({"AUTH": frozenset()}) if (index.text or "").lower() in ("authorization", "x-api-key") else V(base.t)
        if base.items is not None and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int) and -len(base.items) <= node.slice.value < len(base.items):
            return base.items[node.slice.value]
        if isinstance(node.slice, ast.Constant):
            limited = self._field(node.value, base, str(node.slice.value))
            if limited is not None:
                return limited
        return replace(base, items=None, fields=None, text=None, prefix="")

    def _field(self, node: ast.expr, base: V, name: str) -> V | None:
        """A known field of a dictionary, or a field of the arguments that the tool's schema limits."""
        if base.fields is not None:
            found = dict(base.fields).get(name)
            if found is not None:
                return found
        function = self.function
        if function is not None and name in function.closed and function.params and base.whole and f"p:{function.params[0].arg}" in base.t:
            return V({label: ALL for label in base.t})
        return None

    @staticmethod
    def _variable(name: str | None) -> V:
        return V({f"SECRET:{name}": frozenset()}) if name and is_secret_name(name) else EMPTY

    # -- calls ---------------------------------------------------------------------------

    def _callee(self, node: ast.Call) -> Function | None:
        dotted = self.dotted(node.func)
        return self.project.find(self.module, dotted, self.owner or self._enclosing_class(), self.function) if dotted else None

    def _enclosing_class(self) -> str | None:
        scope = self.function
        while scope is not None:
            if scope.owner:
                return scope.owner
            scope = scope.outer
        return None

    @staticmethod
    def _bind(function: Function, call: ast.Call) -> dict[str, ast.expr]:
        names = [a.arg for a in (*function.node.args.posonlyargs, *function.node.args.args)]
        if function.owner and names[:1] and names[0] in ("self", "cls"):
            names = names[1:]
        bound: dict[str, ast.expr] = {}
        for name, argument in zip(names, call.args):
            if isinstance(argument, ast.Starred):
                break
            bound[name] = argument
        everything = {a.arg for a in function.params}
        for keyword in call.keywords:
            if keyword.arg in everything:
                bound[keyword.arg] = keyword.value  # type: ignore[index]
            elif keyword.arg is None:  # **arguments: any parameter not given otherwise
                bound |= {name: keyword.value for name in everything - set(bound) - {"self", "cls"}}
        return bound

    def _call(self, node: ast.Call, env: Env) -> V:
        dotted = self.dotted(node.func) or ""
        receiver = self.ev(node.func.value, env) if isinstance(node.func, ast.Attribute) else EMPTY
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if receiver.type and not dotted.startswith(receiver.type):
            dotted = f"{receiver.type}.{method}"
        elif isinstance(node.func, ast.Name) and self._callee(node) is None:
            dotted = self.ev(node.func, env).call or dotted  # run = subprocess.run; run(…)
        args = [self.ev(a.value if isinstance(a, ast.Starred) else a, env) for a in node.args]
        keywords = {k.arg: self.ev(k.value, env) for k in node.keywords if k.arg}
        for k in node.keywords:
            if k.arg is None:
                keywords["**"] = self.ev(k.value, env)
        shown = dotted or method
        if self.module.script:
            special = self._script_call(node, dotted, method, receiver, args, env)
            if special is not None:
                return special
            dotted, method, args, keywords = jslibs.translate(dotted, method, args, keywords, EMPTY, database=self._uses_database())
        first = args[0] if args else EMPTY
        self._spots(node, dotted, args, keywords)
        target = self._callee(node)
        if target is None and receiver.type and ":" in receiver.type:  # an instance of a class of this project
            home, _, name = receiver.type.partition(":")
            target = self.project.modules[home].functions.get(f"{name}.{method}") if home in self.project.modules else None
        if target is not None:
            return self._apply_summary(target, node, env)
        handed = self._functions_as_arguments(node, method, receiver, env)
        everything = [*args, *keywords.values()]
        external = self._external(node, dotted, method, receiver, args, keywords, first, shown)
        if external is not None:
            return external
        if handed is not None:
            return handed

        # -- values that pass through -----------------------------------------------------
        if dotted in ("os.getenv", "os.environ.get") or (receiver.type == "os.environ" and method in ("get", "pop", "setdefault")):
            return self._variable(first.text)
        if receiver.type == "os.environ" and method in ("copy", "items", "values"):
            return receiver
        if receiver.type == "request.headers" and method == "get":
            return V({"AUTH": frozenset()}) if (first.text or "").lower() in ("authorization", "x-api-key") else V(receiver.t)
        if dotted.endswith("get_access_token") or dotted.endswith("get_http_headers"):
            return V({"AUTH": frozenset()})
        if dotted in CLEAN_ALL:
            return V({k: ALL for k in join_taint(*[a.t for a in everything])}) if dotted not in PARSERS else V(cleaned(first.t, ALL), of=self._names(node.args[:1]))
        if dotted in ("re.sub", "re.subn") and len(args) >= 3:  # keeping only listed characters
            keeps_a_list = re.match(r"\[\^(?:[\w.\- ]|\\[wdsW.\-])+\]\+?\Z", first.text or "") and args[1].text is not None
            return V(cleaned(args[2].t, ALL if keeps_a_list and "." not in (first.text or "") else ("command", "sql", "url") if keeps_a_list else ()), args[2].head)
        if dotted in CLEANERS:
            what = CLEANERS[dotted]
            return V(cleaned(first.t, what), cleaned(first.head, what))
        if dotted in ("pathlib.Path", "pathlib.PurePath", "anyio.Path"):
            return V(join_taint(*[a.t for a in args]), first.head, first.whole and len(args) == 1, first.text, first.prefix, type="pathlib.Path")
        if dotted in ("os.path.join",):
            return V(join_taint(*[a.t for a in args]), first.head)
        if dotted in RESOLVERS:
            return replace(first, resolved=dotted != "os.path.normpath" or first.resolved, whole=first.whole, text=None)
        if dotted == "os.path.expanduser":
            return first
        if receiver.type == "pathlib.Path":
            if method in ("resolve", "absolute"):
                return replace(receiver, resolved=method == "resolve", text=None)
            if method in ("joinpath", "with_name", "with_suffix", "relative_to", "expanduser", "as_posix", "__str__"):
                return replace(_mix(receiver, *args), type="pathlib.Path", head=receiver.head, whole=False)
        if dotted == "urllib.parse.urljoin" and len(args) > 1:
            return V(join_taint(first.t, args[1].t), join_taint(first.head, args[1].head))
        if dotted in PARSERS:
            return V(first.t, first.head, False, of=self._names(node.args[:1]))
        if dotted == "shlex.split":
            return V(first.t, first.t, first.whole, items=(replace(first, whole=True),))
        if method == "format" and receiver.text is not None:
            values = join_taint(*[a.t for a in everything])
            start = receiver.text.split("{", 1)[0]
            return V(values, NONE if _fixed_host(start) else values, False, prefix=start)
        if method == "join" and args:
            return V(join_taint(receiver.t, first.t), first.head if first.items is None else (first.items[0].t if first.items else {}), False, text=None)
        if method in ("append", "extend", "insert", "add", "update") and isinstance(node.func, ast.Attribute):
            name = self.dotted(node.func.value)
            if name and name in env:
                extra = args[-1] if args else V(join_taint(*[v.t for v in keywords.values()]))
                old = env[name]
                items = None
                if old.items is not None and method in ("append", "extend"):
                    items = (*old.items, *((extra,) if method == "append" else extra.items if extra.items is not None else (replace(extra, whole=True),)))
                env[name] = replace(old, t=join_taint(old.t, extra.t), items=items, head=old.head or ({} if old.items else extra.head))
            return EMPTY
        if dotted in STRING_CALLS or (not dotted and not method):
            return replace(first, items=first.items if dotted in ("list", "tuple") else None, type=None) if len(everything) <= 1 else _mix(*everything)
        if receiver.t and method in ("strip", "lower", "upper", "rstrip", "lstrip", "encode", "decode", "casefold", "removeprefix", "removesuffix", "title", "copy", "model_dump", "dict", "get", "pop", "items", "values", "keys"):
            keeps = method in ("strip", "lower", "upper", "rstrip", "lstrip", "encode", "decode", "casefold", "copy", "get", "pop")
            return replace(receiver, whole=receiver.whole and keeps, items=None, text=None, type=None)
        if isinstance(node.func, ast.Name) and self._constructor(dotted):
            return V(join_taint(*[_params(a.t) for a in everything]), type=self._constructor(dotted))
        # An unknown function may return what it was given, but a credential handed to a client object is not returned by it.
        passed = _params(join_taint(receiver.t, *[a.t for a in everything]))
        return V(passed, _params(join_taint(receiver.head, *[a.head for a in args[:1]])), False, type=dotted if dotted in HTTP_TYPES or _is_type(dotted) else None)

    def _functions_as_arguments(self, node: ast.Call, method: str, receiver: V, env: Env) -> V | None:
        """Functions handed to other functions run too: ``to_thread(work, x)``, ``items.map(f)``, ``new Promise(f)``."""
        result: V | None = None
        given = [*node.args, *[k.value for k in node.keywords]]
        for position, argument in enumerate(given):
            target = self._reference(argument, env)
            if target is None or target is self.function:
                continue
            names = [a.arg for a in target.params if a.arg not in ("self", "cls")]
            following = node.args[position + 1 :]
            extra = next((k.value.elts for k in node.keywords if k.arg == "args" and isinstance(k.value, ast.Tuple)), None)
            values = {n: self.ev(v, env) for n, v in zip(names, extra if extra is not None else following) if self._reference(v, env) is None}
            if receiver.t and names and not values:
                values = {names[0]: replace(receiver, items=None, fields=None)}
            outcome = self._substitute(target, values, node, env)
            result = outcome if result is None else join(result, outcome)
        return result

    def _script_call(self, node: ast.Call, dotted: str, method: str, receiver: V, args: list[V], env: Env) -> V | None:
        """JavaScript calls that have no counterpart in the tables."""
        schema = jslibs.zod(dotted, method, receiver, args, EMPTY)
        if schema is not None:
            return schema
        if receiver.type == "zod.object" and method in ("parse", "safeParse", "parseAsync", "safeParseAsync") and args:
            given = args[0]
            fields = tuple((name, V({k: ALL for k in given.t}) if value.type == "zod.closed" else replace(given, fields=None)) for name, value in receiver.fields or ())
            parsed = replace(given, fields=fields)
            return replace(given, fields=(("data", parsed), ("success", EMPTY))) if method.startswith("safe") else parsed
        if dotted == "path.resolve":
            return V(join_taint(*[a.t for a in args]), args[-1].head if args else {}, len(args) == 1 and args[0].whole, resolved=True)
        if dotted == "path.relative" and len(args) == 2:
            return V(args[1].t, args[1].head, type="relative-path", of=self._names(node.args[1:2]) if args[1].resolved else frozenset())
        if dotted in ("util.promisify", "promisify") and node.args:
            return self.ev(node.args[0], env)
        if method in ("bind", "call", "apply") and receiver.call:
            return receiver
        if dotted in ("Promise.all", "Promise.allSettled", "Promise.race", "Promise.resolve") and args:
            return args[0]
        return None

    def _constructor(self, dotted: str) -> str | None:
        if dotted in self.module.classes:
            return f"{self.module.name}:{dotted}"
        home, _, name = dotted.rpartition(".")
        return f"{home}:{name}" if home in self.project.modules and name in self.project.modules[home].classes else None

    def _names(self, nodes: list[ast.expr]) -> frozenset[str]:
        return frozenset(n for node in nodes for n in self._roots(node))

    def _apply_summary(self, target: Function, node: ast.Call, env: Env) -> V:
        return self._substitute(target, {name: self.ev(value, env) for name, value in self._bind(target, node).items()}, node, env)

    def _substitute(self, target: Function, bound: dict[str, V], node: ast.Call, env: Env) -> V:
        """Apply the summary of *target* with its parameters bound to actual values."""
        here = self.module.site(node)
        for name in target.captured:
            if name not in bound:
                bound[name] = env[name] if name in env else self._captured_name(name) or EMPTY

        def substitute(taint: Taint, head: bool = False) -> Taint:
            out: Taint = {}
            for label, done in taint.items():
                if label.startswith("p:"):
                    value = bound.get(label[2:])
                    if value is not None:
                        out = join_taint(out, cleaned(value.head if head else value.t, settle({"": done}, value.resolved)[""]))
                else:
                    out = join_taint(out, {label: done})
            return out

        for hit in target.summary.hits.values():
            labels = live(substitute(hit.labels, hit.head), hit.kind)
            labels = {k: v for k, v in labels.items() if k.startswith("p:") or hit.kind in ("logged", "passthrough")}
            if labels and hit.kind != "returned" and len(hit.steps) < MAX_STEPS:
                whole = hit.whole and any(bound[label[2:]].whole for label in hit.labels if label.startswith("p:") and label[2:] in bound)
                step = Step(here, f"passes it to {target.node.name}()")
                weak = hit.weak or ("A check exists, but it does not cover every case." if any(f"{hit.kind}?" in d for d in labels.values()) else "")
                # A helper runs whatever it is given; here part of that text is fixed, so it is an injection.
                kind = hit.kind if whole or hit.head else {"any-command": "command", "any-sql": "sql"}.get(hit.kind, hit.kind)
                key = (kind, hit.site.file, hit.site.line)
                self.summary.hits.setdefault(key, Hit(kind, hit.sink, hit.site, labels, whole, (step, *hit.steps), hit.head, weak))
        for effect, site in target.summary.effects.items():
            self.summary.effects.setdefault(effect, site)
        result = target.summary.returns
        whole = result.whole and any(bound[label[2:]].whole for label in result.t if label.startswith("p:") and label[2:] in bound)
        return replace(
            result, t=substitute(result.t), head=substitute(result.head, True), whole=whole, items=None, fields=None, of=self._names(node.args) if result.of else frozenset()
        )

    # -- calls into libraries --------------------------------------------------------------

    def _external(self, node: ast.Call, dotted: str, method: str, receiver: V, args: list[V], keywords: dict[str, V], first: V, shown: str) -> V | None:
        """Sinks and effects. A value means the call is one of them; None leaves it to the rules for ordinary calls."""
        if dotted in SHELL or method == "exec_command":
            command = keywords.get("cmd", keywords.get("command", first))
            self.effect("runs-programs", node)
            self.hit("any-command" if command.whole else "command", shown, node, command)
            return EMPTY
        if dotted in ARGV:
            self.effect("runs-programs", node)
            command = keywords.get("args", first)
            shell = keywords.get("shell", EMPTY).text == "True" or (dotted.startswith("anyio.") and command.items is None)
            if shell:
                text = command.items[0] if command.items else command
                self.hit("any-command" if text.whole else "command", f"{shown} with a shell", node, text)
                return EMPTY
            words = args if dotted in ("asyncio.create_subprocess_exec", "os.execl", "os.execlp") else list(command.items) if command.items is not None else [command]
            if words:
                self.hit("any-command", shown, node, replace(words[0], head=words[0].head or words[0].t), head=True)
            ended = False
            for word in words[1:]:
                ended = ended or word.text == "--"
                if not ended and not word.prefix and word.text is None:
                    self.hit("argument", shown, node, word)
            return EMPTY
        if dotted in CODE:
            self.effect("runs-code", node)
            self.hit("code", shown, node, first)
            return EMPTY
        if dotted in TEMPLATE or method == "from_string":
            self.hit("template", shown, node, first)
            return V(first.t)
        if dotted in DESERIALIZE:
            loader = keywords.get("Loader", args[1] if len(args) > 1 else EMPTY)
            safe = "Safe" in (loader.call or "") or keywords.get("weights_only", EMPTY).text == "True"
            if not safe:
                if live(first.t, "deserialize") and any(k.startswith("p:") for k in first.t):
                    self.hit("deserialize", shown, node, first)
                elif first.text is None:
                    self.project.spot("unsafe-loader", self.module.site(node), dotted)
            return V(_params(first.t))
        http = (dotted.rpartition(".")[0] in HTTP_TYPES | {"requests", "httpx", "httpx2"} and method in HTTP_VERBS) or dotted in HTTP_CALLS or method == "goto"
        if http:
            index = 1 if method in ("request", "stream") and len(args) > 1 else 0
            url = keywords.get("url", args[index] if len(args) > index else EMPTY)
            verb = (args[0].text or "").lower() if index else method
            self.effect("network", node)
            if verb in ("post", "put", "patch", "delete"):
                self.effect("mutating-request", node)
            self.hit("url", shown, node, url, head=True)
            headers = keywords.get("headers", EMPTY)
            if "AUTH" in headers.t:
                self.hit("passthrough", shown, node, V({"AUTH": headers.t["AUTH"]}))
            if dotted.startswith("requests") and "timeout" not in keywords and "**" not in keywords:
                self.project.spot("no-timeout", self.module.site(node), dotted)
            return V(type="response")
        if method in SQL_METHODS and self._uses_database() and receiver.type != "response":
            statement = keywords.get("statement", keywords.get("sql", keywords.get("query", first)))
            words = (statement.text or statement.prefix).lstrip(" (\n\t").split(None, 1)
            verb = words[0].lower() if words else ""
            if method != "text":
                self.effect("reads-database" if verb in ("select", "with", "show", "explain", "pragma", "describe") else "writes-database" if verb else "reads-database", node)
            self.hit("any-sql" if statement.whole else "sql", shown, node, statement)
            return V(statement.t) if method == "text" else V(type="response")
        if dotted in READ_PATH or dotted in WRITE_PATH or dotted in DELETE_PATH:
            mode = keywords.get("mode", args[1] if len(args) > 1 else EMPTY).text or ""
            writes = dotted in WRITE_PATH or (dotted.endswith("open") and any(c in mode for c in "wax+"))
            self.effect("deletes-files" if dotted in DELETE_PATH else "writes-files" if writes else "reads-files", node)
            for value in args[:2] if dotted in WRITE_PATH else [keywords.get("file", keywords.get("path", first))]:
                self.hit("path", shown, node, value)
            return V(type="file")
        effect = PATH_METHODS.get(method) or (PATH_TYPED.get(method) if receiver.type == "pathlib.Path" else None)
        if effect:
            mode = (first.text or keywords.get("mode", EMPTY).text or "") if method == "open" else ""
            self.effect("writes-files" if any(c in mode for c in "wax+") else effect, node)
            self.hit("path", f"Path.{method}", node, receiver)
            return V(type="file")
        if re.match(r"(?:logging|logger|log|structlog|loguru)\b", dotted) or dotted == "print" or re.search(r"(?:^|\.)_?log(?:ger|ging)?\.(?:debug|info|warning|error|exception|critical)$", dotted):
            logged = join_taint(*[a.t for a in args])
            self.hit("logged", shown, node, V({k: v for k, v in logged.items() if k.startswith(("SECRET:", "AUTH"))}))
            if dotted == "print" and "file" not in keywords and self.function is not None:
                self.project.spot("print", self.module.site(node), self.function.node.name)
            return EMPTY
        if dotted in ("traceback.format_exc", "traceback.format_exception"):
            return V({"TRACE": frozenset()})
        if method in ("sendmail", "send_message") and any(m.startswith(("smtplib", "aiosmtplib")) for m in self.module.imports.values()):
            self.effect("sends-message", node)
            return EMPTY
        return None

    def _uses_database(self) -> bool:
        modules = jslibs.SQL_MODULES if self.module.script else SQL_MODULES
        names = {n for m in self.project.modules.values() for n in m.imports.values()} if self.module.script else self.module.imports.values()
        return any(name == m or name.startswith(m + ".") for name in names for m in modules)

    def _returned(self, node: ast.AST, value: V) -> None:
        special = {k: v for k, v in value.t.items() if k in ("ENV", "TRACE") or k.startswith("SECRET:")}
        if special:
            site = self.module.site(node)
            self.summary.hits.setdefault(("returned", site.file, site.line), Hit("returned", "return", site, special, value.whole, (Step(site, "is returned to the client"),), False))

    def _spots(self, node: ast.Call, dotted: str, args: list[V], keywords: dict[str, V]) -> None:
        site, facts = self.module.site(node), self.project.report.facts
        if keywords.get("verify", EMPTY).text == "False" or keywords.get("ssl", EMPTY).text == "False" or keywords.get("verify_ssl", EMPTY).text == "False" or dotted == "ssl._create_unverified_context":
            self.project.spot("tls-off", site, dotted)
        short = dotted.rsplit(".", 1)[-1]
        transport = (keywords.get("transport", EMPTY).text or "").lower()
        served = dotted == "uvicorn.run" or short in ("run_http_async", "run_sse_async", "run_streamable_http_async", "streamable_http_app", "sse_app", "http_app") or (short in ("run", "run_async") and transport in NETWORK_TRANSPORTS)
        if served:
            facts.setdefault("http", site.as_dict())
        host = keywords.get("host")
        if host is not None and host.text in EXPOSED_HOSTS and (served or short in ("FastMCP", "MCPServer", "Config", "run", "Settings")):
            self.project.spot("open-listener", site, f"host={host.text!r}")
        if keywords.get("enable_dns_rebinding_protection", EMPTY).text == "False":
            self.project.spot("rebinding", site, "enable_dns_rebinding_protection=False")
        origins = keywords.get("allow_origins")
        if origins is not None and ((origins.items and any(i.text == "*" for i in origins.items)) or origins.text == "*"):
            self.project.spot("any-origin", site, "allow_origins=*")
        if any(name and AUTH_WORDS.search(name) and value.text not in ("None", "False") for name, value in keywords.items()) or AUTH_CALL.search(dotted):
            facts["auth"] = True
        if self.module.script:
            if short in ("StreamableHTTPServerTransport", "NodeStreamableHTTPServerTransport", "SSEServerTransport", "WebStandardStreamableHTTPServerTransport"):
                facts.setdefault("http", site.as_dict())
                protection = next((dict(a.fields).get("enableDnsRebindingProtection", EMPTY).text for a in args if a.fields is not None), None)
                if protection == "False":
                    self.project.spot("rebinding", site, "enableDnsRebindingProtection: false")
                elif protection is None:
                    facts.setdefault("rebinding", site.as_dict())
            if short in ("createMcpExpressApp", "hostHeaderValidation", "localhostHostValidation", "createMcpHonoApp"):
                facts["host_check"] = True
            if short == "listen" and args and (len(args) == 1 or args[1].text in EXPOSED_HOSTS or args[1].call or isinstance(node.args[1], jsparse.FnName)):
                self.project.spot("listen", site, "without an address, Node listens on every interface" if len(args) == 1 or args[1].text is None else f"host={args[1].text!r}")
            if dotted == "cors" and (not args or dict(args[0].fields or ()).get("origin", EMPTY).text in ("*", "True")):
                self.project.spot("any-origin", site, "every website may read the answers")


# -- small helpers ---------------------------------------------------------------------------------


def _weak() -> frozenset[str]:
    return frozenset({"path?", "command?", "url?", "sql?", "argument?"})


def _params(taint: Taint) -> Taint:
    return {k: v for k, v in taint.items() if k.startswith("p:")}


def _mix(*values: V) -> V:
    return V(join_taint(*[v.t for v in values]), values[0].head if values else {}, False)


def _fixed_host(prefix: str) -> bool:
    """Does this beginning settle which host a URL goes to? A relative path does too: it follows a fixed base."""
    return bool(re.match(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#]+[/?#]|/(?!/)", prefix)) or (bool(prefix) and "://" not in prefix and not prefix.startswith(("http", "//")))


def _is_type(dotted: str) -> bool:
    return bool(re.match(r"(?:jinja2|yaml|zipfile)\.[A-Z]", dotted))


def _known_type(dotted: str | None) -> str | None:
    return dotted if dotted in HTTP_TYPES or dotted == "pathlib.Path" else None


def _closed_type(annotation: ast.expr | None) -> bool:
    """A type whose values cannot carry an attack once they are validated: numbers, literals, a pattern."""
    if annotation is None:
        return False
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except (SyntaxError, ValueError):
            return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return all(_closed_type(side) or (isinstance(side, ast.Constant) and side.value is None) for side in (annotation.left, annotation.right))
    if isinstance(annotation, ast.Subscript):
        outer = annotation.value.attr if isinstance(annotation.value, ast.Attribute) else getattr(annotation.value, "id", "")
        if outer == "Literal":
            return True
        if outer == "Annotated" and isinstance(annotation.slice, ast.Tuple):
            for extra in annotation.slice.elts[1:]:
                for keyword in getattr(extra, "keywords", []):
                    if keyword.arg == "pattern" and isinstance(keyword.value, ast.Constant) and str(keyword.value.value).endswith("$") and str(keyword.value.value).startswith("^"):
                        return True
            return _closed_type(annotation.slice.elts[0])
        if outer in ("Optional", "list", "List", "Sequence", "set", "tuple"):
            inner = annotation.slice
            return all(_closed_type(e) for e in (inner.elts if isinstance(inner, ast.Tuple) else [inner]) if not (isinstance(e, ast.Constant) and e.value is ...))
        return False
    name = annotation.attr if isinstance(annotation, ast.Attribute) else getattr(annotation, "id", "")
    return name in ("int", "float", "bool", "UUID", "date", "datetime", "Decimal")


def _wildcard(pattern: ast.pattern) -> bool:
    return isinstance(pattern, ast.MatchAs) and pattern.pattern is None


def _captured(pattern: ast.pattern) -> list[str]:
    return [n.name for n in ast.walk(pattern) if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name]


# -- handlers ----------------------------------------------------------------------------------------

_KINDS = {
    "tool": "tool", "resource": "resource", "resource_template": "resource", "prompt": "prompt", "call_tool": "tool", "read_resource": "resource", "get_prompt": "prompt",
    "add_tool": "tool", "add_resource": "resource", "add_prompt": "prompt", "from_function": "tool", "on_call_tool": "tool", "on_read_resource": "resource",
    "on_get_prompt": "prompt",
}  # fmt: skip
_CONTEXT = re.compile(r"\b(?:Context|ServerRequestContext|RequestContext|Session)\b")


def handlers(project: Project) -> list[tuple[Handler, Function]]:
    """Functions that an MCP client can reach."""
    found: list[tuple[Handler, Function]] = []
    uses_mcp = any(re.search(r"modelcontextprotocol|(?:^|[._/@-])(?:fast)?mcp", name) for m in project.modules.values() for name in m.imports.values())
    if not uses_mcp:
        return []
    for module in project.modules.values():
        if module.script:
            _script_handlers(project, module, found)
    for function in project.functions.values():
        for decorator in function.node.decorator_list:
            call = decorator if isinstance(decorator, ast.Call) else None
            target = call.func if call else decorator
            if function.module.script and isinstance(target, ast.Name) and target.id in ("Tool", "Resource", "Prompt"):  # NestJS
                config = call.args[0] if call and call.args and isinstance(call.args[0], ast.Dict) else None
                _script_handler(project, function, target.id.lower(), config, function.module.site(function.node), found)
                break
            if isinstance(target, ast.Attribute) and target.attr in _KINDS and target.attr not in ("from_function",) and not function.module.script:
                found.append((_describe(function, _KINDS[target.attr], call, function.module.site(function.node)), function))
                break
    for module in project.modules.values():
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call) or module.script:
                continue
            method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
            given = [(method, node.args[0])] if method in ("add_tool", "tool", "from_function", "add_prompt", "add_resource") and node.args else []
            given += [(k.arg, k.value) for k in node.keywords if k.arg in ("on_call_tool", "on_read_resource", "on_get_prompt")]
            for name, reference in given:
                dotted = Runner(project, module, None).dotted(reference)
                function = project.find(module, dotted) if dotted else None
                if function is None and dotted:  # registered from inside a function or a class
                    matches = [f for q, f in module.functions.items() if q == dotted.removeprefix("self.") or q.endswith("." + dotted.removeprefix("self."))]
                    function = matches[0] if len(matches) == 1 else None
                if function is not None and all(function is not f for _, f in found):
                    found.append((_describe(function, _KINDS[name], node, module.site(node)), function))
    return found


def _describe(function: Function, kind: str, call: ast.Call | None, site: Site) -> Handler:
    keywords = {k.arg: k.value for k in call.keywords if k.arg} if call else {}

    def text(name: str) -> str | None:
        value = keywords.get(name)
        return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None

    name = text("name") or function.node.name
    if call and kind != "resource" and isinstance(call.func, ast.Attribute) and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        name = call.args[0].value
    hints: dict[str, bool] = {}
    annotations = keywords.get("annotations")
    pairs: list[tuple[Any, ast.expr]] = []
    if isinstance(annotations, ast.Dict):
        pairs = [(k.value, v) for k, v in zip(annotations.keys, annotations.values) if isinstance(k, ast.Constant)]
    elif isinstance(annotations, ast.Call):
        pairs = [(k.arg, k.value) for k in annotations.keywords]
    for key, value in pairs:
        camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), str(key))
        if camel.endswith("Hint") and isinstance(value, ast.Constant) and isinstance(value.value, bool):
            hints[camel] = value.value
    parameters = [a.arg for a in function.params if a.arg not in ("self", "cls", "ctx", "context") and not (a.annotation is not None and _CONTEXT.search(ast.unparse(a.annotation)))]
    return Handler(name, kind, site, function.id, text("description") or ast.get_docstring(function.node) or "", parameters, hints)


_REGISTER = {
    "tool": "tool", "registerTool": "tool", "addTool": "tool", "resource": "resource", "registerResource": "resource", "addResource": "resource",
    "resourceTemplate": "resource", "addResourceTemplate": "resource", "prompt": "prompt", "registerPrompt": "prompt", "addPrompt": "prompt",
}  # fmt: skip
_REQUESTS = {
    "CallToolRequestSchema": ("tool", "tools/call"), "tools/call": ("tool", "tools/call"), "ReadResourceRequestSchema": ("resource", "resources/read"),
    "resources/read": ("resource", "resources/read"), "GetPromptRequestSchema": ("prompt", "prompts/get"), "prompts/get": ("prompt", "prompts/get"),
}  # fmt: skip
_CALLBACKS = ("execute", "handler", "run", "callback", "call", "load", "func", "fn", "read", "invoke")


def _script_handlers(project: Project, module: Module, found: list[tuple[Handler, Function]]) -> None:
    """Handlers of the TypeScript SDK, FastMCP and plain tool tables."""
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
            method, first = node.func.attr, node.args[0]
            if method == "setRequestHandler" and len(node.args) > 1:
                wanted = first.value if isinstance(first, ast.Constant) else getattr(first, "id", getattr(first, "attr", ""))
                function = _script_function(project, module, node.args[-1])
                if wanted in _REQUESTS and function:
                    kind, name = _REQUESTS[wanted]
                    _script_handler(project, function, kind, None, module.site(node), found, name=name)
            elif method in _REGISTER and len(node.args) > 1 and isinstance(first, ast.Constant) and isinstance(first.value, str):
                function = _script_function(project, module, node.args[-1])
                if function:
                    texts = [a.value for a in node.args[1:-1] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                    settings = [a for a in node.args[1:-1] if not isinstance(a, ast.Constant)]
                    _script_handler(project, function, _REGISTER[method], settings, module.site(node), found, name=first.value, description=texts[0] if texts else "")
        elif isinstance(node, ast.Dict):
            entries = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
            callback = next((entries[k] for k in _CALLBACKS if k in entries), None)
            if callback is None or not ({"name", "uri", "uriTemplate"} & entries.keys()) or not ({"description", "inputSchema", "parameters", "schema", "input", "uri", "uriTemplate"} & entries.keys()):
                continue
            function = _script_function(project, module, callback)
            if function:
                _script_handler(project, function, "resource" if {"uri", "uriTemplate"} & entries.keys() else "tool", node, module.site(node), found)


def _script_function(project: Project, module: Module, node: ast.expr) -> Function | None:
    """The function an argument stands for, looking through ``bind`` and wrappers such as ``withLogging(fn)``."""
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "bind":
            return _script_function(project, module, node.func.value)
        return next((f for a in node.args if (f := _script_function(project, module, a)) is not None), None)
    dotted = Runner(project, module, None).dotted(node)
    if not dotted:
        return None
    function = project.find(module, dotted)
    if function is None:
        tail = dotted.removeprefix("self.")
        matches = [f for q, f in module.functions.items() if q == tail or q.endswith("." + tail)]
        function = matches[0] if len(matches) == 1 else None
    return function


def _script_handler(
    project: Project, function: Function, kind: str, settings: Any, site: Site, found: list[tuple[Handler, Function]], *, name: str = "", description: str = ""
) -> None:
    if any(function is f for _, f in found):
        return
    runner = Runner(project, function.module, None)
    hints: dict[str, bool] = {}
    for value in [runner.ev(s, {}) for s in (settings if isinstance(settings, list) else [settings] if settings is not None else [])]:
        fields = dict(value.fields or ())
        name = name or (fields["name"].text or "" if "name" in fields else "")
        description = description or (fields["description"].text or "" if "description" in fields else "")
        for source in (fields, dict(fields["annotations"].fields or ()) if "annotations" in fields else {}):
            hints |= {k: v.text == "True" for k, v in source.items() if k.endswith("Hint") and v.text in ("True", "False")}
        schema = next((fields[k] for k in ("inputSchema", "parameters", "schema", "input", "argsSchema") if k in fields), value)
        function.closed |= {k for k, v in schema.fields or () if v.type == "zod.closed"}
    params = [a.arg for a in function.params if a.arg != "self"][: 2 if kind == "resource" else 1]
    found.append((Handler(name or function.node.name, kind, site, function.id, description, params, hints), function))


def analyse(root: Path, files: list[Path]) -> Report:
    project = Project(root, files)
    entries = handlers(project)  # before solving: schemas decide which arguments matter
    project.solve()
    report = project.report
    report.language = "/".join(sorted({"javascript" if m.script else "python" for m in project.modules.values()})) or "none"
    seen: set[tuple[str, str, int, str]] = set()
    for handler, function in entries:
        handler.effects = dict(function.summary.effects)
        report.handlers.append(handler)
        for hit in function.summary.hits.values():
            names = sorted(k for k in hit.labels if not k.startswith("p:") or k[2:] in handler.parameters)
            if not names or (hit.kind, hit.site.file, hit.site.line, handler.name) in seen:
                continue
            seen.add((hit.kind, hit.site.file, hit.site.line, handler.name))
            source = ", ".join(("arguments" if re.match(r"_d\d", n[2:]) else n[2:]) if n.startswith("p:") else n for n in names)
            start = Step(function.module.site(function.node), f"{handler.kind} {handler.name} receives {source}" if any(n.startswith("p:") for n in names) else f"{handler.kind} {handler.name}")
            report.flows.append(Flow(hit.kind, handler.name, handler.kind, source, hit.sink, hit.site, [start, *hit.steps], hit.weak))
    report.spots = [s for s in project.spots.values() if s.kind != "print" and (s.kind != "listen" or "http" in report.facts)]
    reachable = _reachable(project, [f for _, f in entries])
    report.spots += [s for s in project.spots.values() if s.kind == "print" and s.note in reachable]
    return report


def _reachable(project: Project, start: list[Function]) -> set[str]:
    names: set[str] = set()
    pending = list(start)
    while pending:
        function = pending.pop()
        if function.id in names:
            continue
        names.add(function.id)
        runner = Runner(project, function.module, function)
        for node in ast.walk(function.node):
            if isinstance(node, ast.Call) and (target := runner._callee(node)) is not None:
                pending.append(target)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not function.node:
                names.add(f":{node.name}")
    return {name.rsplit(":", 1)[1].rsplit(".", 1)[-1] for name in names}
