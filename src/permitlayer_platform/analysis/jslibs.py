"""What JavaScript library calls mean, in terms of the Python calls that the engine knows.

``translate`` maps a call and its arguments; the engine then applies one set of
rules. Only the meaning is mapped: reports show the original name.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

SHELL = {"child_process.exec", "child_process.execSync", "shelljs.exec", "execa.execaCommand", "execa.execaCommandSync", "execa.command"}
SPAWN = {
    "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync", "child_process.fork", "execa.execa", "execa.execaSync",
    "execa", "cross-spawn", "cross-spawn.spawn", "cross-spawn.sync", "node-pty.spawn",
}  # fmt: skip
CODE = {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script", "vm2.VM.run", "vm2.NodeVM.run", "import", "require"}
TEMPLATE = {"ejs.render", "ejs.compile", "handlebars.compile", "Handlebars.compile", "pug.compile", "pug.render", "nunjucks.renderString", "lodash.template", "mustache.render"}
FS_READ = {"readFile", "readFileSync", "createReadStream", "readdir", "readdirSync", "opendir", "opendirSync", "open", "openSync", "readlink", "readJson", "readJSON"}
FS_WRITE = {
    "writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream", "mkdir", "mkdirSync", "truncate", "chmod", "chmodSync", "outputFile", "ensureDir",
    "writeJson", "writeJSON", "utimes", "mkdtemp",
}  # fmt: skip
FS_MOVE = {"rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "copy", "move", "symlink", "symlinkSync", "link", "linkSync"}
FS_DELETE = {"unlink", "unlinkSync", "rm", "rmSync", "rmdir", "rmdirSync", "remove", "removeSync", "emptyDir"}
VERBS = {"get", "post", "put", "patch", "delete", "head", "request", "stream"}
HTTP_LIBRARIES = {"axios", "got", "superagent", "needle", "ky"}
FETCH = {"fetch", "node-fetch", "node-fetch.default", "undici.fetch", "undici.request", "cross-fetch", "cross-fetch.fetch", "globalThis.fetch", "window.fetch"}
SQL_MODULES = (
    "pg", "mysql", "mysql2", "mysql2.promise", "sqlite3", "better-sqlite3", "mssql", "knex", "@prisma/client", "typeorm", "sequelize", "duckdb", "@libsql/client", "tedious",
    "oracledb", "snowflake-sdk", "@google-cloud/bigquery", "postgres", "sqlite", "@duckdb/node-api", "node:sqlite", "bun:sqlite", "slonik", "@clickhouse/client",
)  # fmt: skip
SQL_METHODS = {"query", "execute", "prepare", "exec", "all", "get", "run", "each", "raw", "$queryRawUnsafe", "$executeRawUnsafe", "unsafe", "queryAsync", "batch"}
_PLAIN = {
    "path.basename": "os.path.basename", "path.normalize": "os.path.normpath", "encodeURIComponent": "urllib.parse.quote", "JSON.stringify": "json.dumps", "String": "str",
    "Number": "int", "parseInt": "int", "parseFloat": "float", "Boolean": "bool", "Number.parseInt": "int", "Number.parseFloat": "float", "BigInt": "int", "structuredClone": "dict",
    "Object.entries": "list", "Object.values": "list", "Object.keys": "list", "Array.from": "list", "Object.assign": "dict", "Object.fromEntries": "dict", "Set": "set",
    "Buffer.from": "bytes", "shell-quote.quote": "shlex.quote", "os.homedir": "len", "crypto.randomUUID": "uuid.UUID", "sanitize-filename": "werkzeug.utils.secure_filename",
    "fs.realpath": "os.path.realpath", "fs.realpathSync": "os.path.realpath", "fs.promises.realpath": "os.path.realpath", "node-serialize.unserialize": "pickle.loads",
}  # fmt: skip


def translate(dotted: str, method: str, args: list[Any], keywords: dict[str, Any], empty: Any, *, database: bool) -> tuple[str, str, list[Any], dict[str, Any]]:
    """(name, method, arguments, keywords) as the engine expects them. Unknown calls come back unchanged."""

    def constant(text: str) -> Any:
        return replace(empty, text=text, prefix=text)

    def get(value: Any, *names: str) -> Any:
        fields = dict(value.fields or ())
        return next((fields[n] for n in names if n in fields), empty)

    first = args[0] if args else empty
    if dotted in _PLAIN:
        return _PLAIN[dotted], method, args, keywords
    if dotted in SHELL:
        return "os.system", "system", args[:1], {}
    if dotted in SPAWN:
        listed = args[1] if len(args) > 1 and args[1].fields is None else empty
        options = args[-1] if len(args) > 1 and args[-1].fields is not None else empty
        rest = listed.items if listed.items is not None else ((replace(listed, whole=True),) if listed.t else ())
        shell = get(options, "shell")
        return "subprocess.run", "run", [replace(empty, items=(first, *rest), t={**listed.t, **first.t})], {"shell": constant("True")} if shell.text not in (None, "False") else {}
    if dotted in CODE:
        return ("exec" if dotted not in ("import", "require") else "__import__"), "", args[-1:] if dotted == "Function" else args[:1], {}
    if dotted in TEMPLATE:
        return "jinja2.Template", "Template", args[:1], {}
    module, _, last = dotted.rpartition(".")
    if module in ("fs", "fs.promises", "fsPromises", "fsp"):
        if last in FS_READ:
            return "open", "open", args[:1], {}
        if last in FS_WRITE:
            return "open", "open", args[:1], {"mode": constant("w")}
        if last in FS_MOVE:
            return "shutil.copy", "copy", args[:2], {}
        if last in FS_DELETE:
            return "os.remove", "remove", args[:1], {}
    if dotted == "path.join":
        return "os.path.join", "join", args, {}
    if dotted == "URL":
        return ("urllib.parse.urljoin", "urljoin", [args[1], args[0]], {}) if len(args) > 1 else ("urllib.parse.urlparse", "urlparse", args, {})
    if dotted in FETCH or dotted in HTTP_LIBRARIES:
        options = args[1] if len(args) > 1 else empty
        url = first
        if first.fields is not None:  # axios({url, method, headers})
            url, options = get(first, "url"), first
        verb = get(options, "method").text or "get"
        return "httpx.request", "request", [constant(verb.lower()), url], {"headers": get(options, "headers")} | _agent(options, constant, get)
    if (module in HTTP_LIBRARIES or module == "httpx.Client") and last in VERBS:
        options = args[-1] if len(args) > 1 and args[-1].fields is not None else empty
        if last == "request" and first.fields is not None:
            return "httpx.request", "request", [constant((get(first, "method").text or "get").lower()), get(first, "url")], {"headers": get(first, "headers")}
        return f"httpx.{last}", last, [first], {"headers": get(options, "headers")} | _agent(options, constant, get)
    if dotted in ("axios.create", "got.extend", "ky.create"):
        return "httpx.Client", "Client", [], {}
    if module in ("http", "https") and last in ("get", "request"):
        url = first if first.fields is None else get(first, "host", "hostname")
        return "httpx.get", "get", [replace(url, head=url.t) if first.fields is not None else url], {} | _agent(first, constant, get)
    if dotted in ("console.log", "console.info", "console.debug", "process.stdout.write"):
        return "print", "print", args, {}
    if dotted in ("console.error", "console.warn"):
        return "print", "print", args, {"file": empty}
    if database and method in SQL_METHODS and not dotted.startswith(("Map.", "http")) and first.fields is None:
        return dotted, "execute", args, keywords
    return dotted, method, args, keywords


def _agent(options: Any, constant: Any, get: Any) -> dict[str, Any]:
    return {"verify": constant("False")} if get(options, "rejectUnauthorized").text == "False" or get(options, "strictSSL").text == "False" else {}


def zod(dotted: str, method: str, receiver: Any, args: list[Any], empty: Any) -> Any | None:
    """The part of a zod schema that matters: which fields can only hold values that are harmless anywhere."""
    if receiver.type and receiver.type.startswith("zod."):
        if method in ("uuid", "datetime", "date", "int", "ip", "cuid", "cuid2", "ulid", "nanoid"):
            return replace(receiver, type="zod.closed")
        if method == "regex" and args and re.match(r"\^[\s\S]*\$\Z", args[0].text or ""):
            return replace(receiver, type="zod.closed")
        if method in ("extend", "merge") and args and args[0].fields is not None:
            return replace(receiver, fields=(*(receiver.fields or ()), *args[0].fields))
        if method in ("transform", "preprocess", "pipe", "or"):
            return replace(receiver, type="zod.open")
        if method in ("parse", "safeParse", "parseAsync", "safeParseAsync"):
            return None
        return receiver
    if dotted.startswith("zod."):
        name = dotted.rsplit(".", 1)[-1]
        if name in ("object", "strictObject", "looseObject"):
            return replace(empty, type="zod.object", fields=args[0].fields if args and args[0].fields is not None else ())
        if name in ("array", "optional", "nullable"):
            return replace(empty, type=args[0].type if args else "zod.open", fields=args[0].fields if args else None)
        if dotted.startswith("zod.coerce.") or dotted.startswith("zod.z.coerce."):
            return replace(empty, type="zod.closed" if name in ("number", "boolean", "date", "bigint") else "zod.open")
        closed = name in ("number", "boolean", "enum", "nativeEnum", "literal", "int", "uuid", "bigint", "date", "null", "guid", "ulid", "nanoid", "ipv4", "ipv6", "stringbool")
        return replace(empty, type="zod.closed" if closed else "zod.open")
    return None
