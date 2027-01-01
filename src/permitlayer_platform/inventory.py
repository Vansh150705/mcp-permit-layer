"""The inventory: servers, and every place that declares them.

A server is identified by what it starts or where it is (``npm:…``, ``url:…``,
``path:…``), so the same package configured in three clients is one server with
three declarations. A declaration keeps the shape of its environment and
headers, not their values; the exact entry is read again from its file, or
opened from the vault for one that was entered by hand, when a connection needs
it.

An identity groups entries and proves nothing about them: an argument or a
variable can make one of them run other code. So an approval covers the entries
that were reviewed, each by its digest. A server with any other entry counts as
``changed`` until that one is reviewed too.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Collection, Mapping

from permitlayer_platform import clients, ids
from permitlayer_platform.addresses import PERCENT_NAME
from permitlayer_platform.audit import AuditTrail
from permitlayer_platform.clients import Client, Parsed, RawServer
from permitlayer_platform.commands import Launch, analyse, container_options, display_name, for_url
from permitlayer_platform.db import Database, dumps, loads
from permitlayer_platform.errors import PlatformError, conflict, invalid, not_found
from permitlayer_platform.redact import redact, redact_args, redact_command, redact_obj, redact_variable
from permitlayer_platform.scopes import Scopes
from permitlayer_platform.vault import Vault

STATUSES = ("unreviewed", "approved", "blocked", "retired")  # and "changed", which nobody sets: approved, but not every entry
_VARIABLE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]{0,2000}))?\}|\$\{input:([^}]{1,200})\}|\$([A-Za-z_][A-Za-z0-9_]*)|" + PERCENT_NAME)


@dataclass(frozen=True)
class Change:
    """Something that differs from the last look. Monitoring turns these into alerts."""

    kind: str  # "server.added", "declaration.added", "declaration.changed", "declaration.removed", "declaration.returned"
    server_id: str
    server: str
    client: str
    path: str
    detail: str = ""

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def without_values(text: str) -> str:
    """*text* as it is when no variable that it names is set: each gives way to its own default, or to nothing."""
    for _ in range(5):  # a default can name another variable
        text, count = _VARIABLE.subn(lambda match: match[2] or "", text)
        if not count:
            break
    return text


def launch_of(raw: RawServer) -> Launch:
    raw = raw.placed()
    return for_url(raw.url) if raw.url else analyse(raw.command or "", raw.args, raw.cwd)


def _shown(text: str | None) -> str | None:
    return redact_command(text) if text else None


def _package(launch: Launch) -> dict[str, Any]:
    return {"ecosystem": launch.ecosystem, "package": _shown(launch.package), "version": _shown(launch.version), "pinned": launch.pinned, "origin": launch.origin}


_DECLARATIONS = (
    "SELECT d.*, a.digest IS NOT NULL AS approved FROM declarations d LEFT JOIN server_approvals a ON a.server_id = d.server_id AND a.digest = d.review"
)


def _declaration(row: dict[str, Any]) -> dict[str, Any]:
    return {**row, "spec": loads(row["spec"]), "enabled": bool(row["enabled"]), "approved": bool(row["approved"])}


class Inventory:
    def __init__(self, db: Database, audit: AuditTrail, scopes: Scopes, vault: Vault, key: bytes) -> None:
        self.db = db
        self.audit = audit
        self.scopes = scopes
        self.vault = vault
        self._key = key

    # -- describing an entry ---------------------------------------------------------

    def digest(self, raw: RawServer) -> str:
        """Identifies exactly what would run: everything in the entry that reaches the server, as it is written, and where it starts.

        Nothing is left out as harmless, because nobody can tell that from a
        name or a value: a variable called ``…_ADDRESS`` can start a program. A
        credential written into the entry therefore counts as well, and one
        that is only referred to does not: what a reference stands for is not
        known here. The digest is keyed, because a secret in it may be guessable.
        """
        body = [
            raw.transport, raw.command, list(raw.args), raw.cwd, raw.scope, raw.root, raw.url, sorted(map(list, raw.env)),
            sorted([name.lower(), text] for name, text in raw.headers), dict(raw.options).get("envFile"),
        ]  # fmt: skip
        return self._keyed(dumps(body))

    def review(self, raw: RawServer) -> str:
        """Identifies what a reviewer sees: what would run, and what the client lets it do without asking."""
        return self._keyed(dumps([self.digest(raw), sorted(dict(raw.options).items())]))

    def _keyed(self, text: str) -> str:
        return hmac.new(self._key, text.encode("utf-8"), hashlib.sha256).hexdigest()

    def spec(self, raw: RawServer) -> dict[str, Any]:
        """What is stored about an entry: everything except secret values."""
        launch = launch_of(raw)
        command, args = _shown(raw.command), redact_args(raw.args)
        hidden = [shown for at, (shown, arg) in enumerate(zip(args, raw.args)) if shown != arg and at not in launch.assigned]
        unclear = launch.unclear
        if unclear and not any(unclear in text for text in (command or "", *args)):  # it holds what the entry as it is shown does not
            unclear = "[redacted]"
        # The words of an unclear command are taken apart without knowing what they are, so a part of a credential could be among them.
        container = container_options(command or "", args) if launch.unclear else container_options(raw.command or "", raw.args)
        return {
            "transport": raw.transport, "command": command, "args": args, "cwd": _shown(raw.cwd), "root": raw.root,
            "url": _shown(raw.url), "env": raw.shapes(raw.env), "headers": raw.shapes(raw.headers),
            "options": redact_obj(dict(raw.options)), "secret_in_args": args != list(raw.args) or command != raw.command,
            "launch": {
                "runner": launch.runner, **_package(launch), "path": _shown(launch.path), "url": _shown(launch.url), "shell": _shown(launch.shell_text),
                "extras": [_package(extra) for extra in launch.extras], "sources": [[option, _shown(place)] for option, place in launch.sources],
                "loads": list(map(_shown, launch.loads)), "variables": {name: redact_variable(name, value) for name, value in launch.variables},
                "container": [[option, _shown(value)] for option, value in container], "unclear": unclear and unclear[:200],
                "hidden": [*([command] if command != raw.command else []), *hidden] if launch.digest else [],  # it could be a part of what starts
            },
        }  # fmt: skip

    # -- writing ---------------------------------------------------------------------

    def _server_for(self, raw: RawServer, hidden: list[str], actor: str) -> tuple[str, bool]:
        """The server that an entry belongs to. *hidden* is what its record leaves out of the command although it could decide what starts."""
        launch = launch_of(raw)
        identity, told = redact_command(launch.identity), launch.identity
        if hidden:
            told = dumps([told, raw.command, list(raw.args)])
        if identity != told:  # two servers that differ only in what was taken out stay two
            identity += f" ~{self._keyed(told)[:12]}"
        moment = ids.now()
        row = self.db.one("SELECT id FROM servers WHERE identity = ?", (identity,))
        if row:
            self.db.update("servers", {"id": row["id"]}, {"last_seen_at": moment})
            return row["id"], False
        ident = ids.new_id("srv")
        self.db.insert(
            "servers",
            {"id": ident, "identity": identity, "name": raw.name or redact_command(display_name(launch)), "transport": "http" if launch.url else raw.transport,
             "status": "unreviewed", "package": _shown(launch.package), "source_path": _shown(launch.path), "first_seen_at": moment,
             "last_seen_at": moment, "created_by": actor},
        )  # fmt: skip
        return ident, True

    def declare(self, client: str, path: str, raw: RawServer, actor: str) -> tuple[str, str, list[Change]]:
        """Record one entry. Returns the server, the declaration and what changed."""
        moment, project = ids.now(), raw.project or ""
        digest, review, spec = self.digest(raw), self.review(raw), self.spec(raw)
        changes: list[Change] = []
        with self.db.tx():
            server_id, added = self._server_for(raw, spec["launch"]["hidden"], actor)
            name = self.db.value("SELECT name FROM servers WHERE id = ?", (server_id,))
            row = self.db.one("SELECT * FROM declarations WHERE client = ? AND path = ? AND project = ? AND name = ?", (client, path, project, raw.name))
            if added:
                changes.append(Change("server.added", server_id, name, client, path))
            if row is None:
                ident = ids.new_id("dcl")
                self.db.insert(
                    "declarations",
                    {"id": ident, "server_id": server_id, "client": client, "scope": raw.scope, "path": path, "project": project, "name": raw.name,
                     "digest": digest, "review": review, "spec": dumps(spec), "enabled": int(raw.enabled), "first_seen_at": moment, "last_seen_at": moment},
                )  # fmt: skip
                if not added:
                    changes.append(Change("declaration.added", server_id, name, client, path))
            else:
                ident = row["id"]
                if row["gone_at"]:
                    changes.append(Change("declaration.returned", server_id, name, client, path))
                elif detail := self._differences(row, server_id, digest, spec, raw.enabled):
                    changes.append(Change("declaration.changed", server_id, name, client, path, detail))
                self.db.update(
                    "declarations", {"id": ident},
                    {"server_id": server_id, "digest": digest, "review": review, "spec": dumps(spec), "enabled": int(raw.enabled), "last_seen_at": moment, "gone_at": None, "scope": raw.scope},
                )  # fmt: skip
        return server_id, ident, changes

    @staticmethod
    def _differences(row: dict[str, Any], server_id: str, digest: str, spec: dict[str, Any], enabled: bool) -> str:
        """What changed in an entry since it was last seen, in words."""

        def switches(spec: dict[str, Any]) -> dict[str, Any]:
            return {name: value for name, value in spec["options"].items() if name != "envFile"}

        found = []
        if row["server_id"] != server_id:
            found.append("it starts something else now")
        elif row["digest"] != digest:
            found.append("its command, address or environment changed")
        if switches(loads(row["spec"])) != switches(spec):
            found.append("its approval or tool settings changed")
        if bool(row["enabled"]) != enabled:
            found.append(f"it was switched {'on' if enabled else 'off'}")
        return "; ".join(found)

    def sync_file(self, client: Client, path: Path, parsed: Parsed, actor: str) -> list[Change]:
        """Record everything one file declares, and close what it no longer does."""
        changes: list[Change] = []
        seen: set[str] = set()
        with self.db.tx():
            for raw in parsed.servers:
                _, ident, found = self.declare(client.id, str(path), raw, actor)
                seen.add(ident)
                changes += found
            changes += self.close_file(str(path), client.id, seen)
        return changes

    def close_file(self, path: str, client: str, keep: Collection[str] = ()) -> list[Change]:
        """Mark what a file no longer declares as gone: everything recorded for it but *keep*."""
        rows = self.db.all(
            "SELECT d.id, d.server_id, d.client, d.path, s.name FROM declarations d JOIN servers s ON s.id = d.server_id "
            "WHERE d.path = ? AND d.client = ? AND d.gone_at IS NULL",
            (path, client),
        )
        changes = []
        for row in rows:
            if row["id"] not in keep:
                self.db.update("declarations", {"id": row["id"]}, {"gone_at": ids.now()})
                changes.append(Change("declaration.removed", row["server_id"], row["name"], row["client"], row["path"]))
        return changes

    def add_manual(self, raw: RawServer, actor: str, *, client: str = "manual", label: str = "added by hand") -> tuple[str, str]:
        """Record an entry that has no file. Its exact form is sealed in the vault."""
        raw = replace(raw, scope="manual")
        with self.db.tx():
            server_id, ident, _ = self.declare(client, label, raw, actor)
            self.vault.put(f"declaration:{ident}", dumps(asdict(raw)), actor)
            self.audit.record(actor, "inventory.add", server_id, name=raw.name, client=client)
        return server_id, ident

    def import_document(self, client: Client, text: str, label: str, actor: str) -> dict[str, Any]:
        """Record the servers of a pasted or uploaded configuration."""
        try:
            parsed = clients.parse(client, text, suffix=".toml" if client.id == "codex" else ".json")
        except ValueError as exc:
            raise invalid(f"That is not a readable configuration: {exc}.", code="malformed") from exc
        if not parsed.servers:
            raise invalid("No servers were found in it. " + " ".join(parsed.problems[:3]), code="empty")
        made = [self.add_manual(raw, actor, client=client.id, label=f"import:{label}") for raw in parsed.servers]
        return {"servers": sorted({server for server, _ in made}), "problems": parsed.problems}

    # -- decisions about servers -----------------------------------------------------

    def set_status(self, server_id: str, status: str, actor: str, note: str = "", *, entries: Collection[str] = ()) -> None:
        """Record a decision. An approval names the *entries* that were looked at, each by its "review" digest, and covers only those."""
        if status not in STATUSES:
            raise invalid(f"Unknown status {status!r}.")
        if bool(entries) != (status == "approved"):
            raise invalid("An approval names the entries that were reviewed." if status == "approved" else "Only an approval names entries.")
        with self.db.tx():
            row, entries = self.require(server_id), sorted(set(entries))
            if "" in entries or not {d["review"] for d in self.declarations(server_id)}.issuperset(entries):
                raise conflict("An entry changed since it was reviewed. Look at the server again.", code="declaration_changed")
            self.db.execute("DELETE FROM server_approvals WHERE server_id = ?", (server_id,))
            for digest in entries:
                self.db.insert("server_approvals", {"server_id": server_id, "digest": digest})
            self.db.update("servers", {"id": server_id}, {"status": status, "reviewed_by": actor, "reviewed_at": ids.now()})
            self.audit.record(actor, "inventory.status", server_id, name=row["name"], was=row["status"], now=status, entries=entries, note=note)

    def describe(self, server_id: str, actor: str, *, name: str | None = None, owner: str | None = None, notes: str | None = None, tags: list[str] | None = None) -> None:
        changes = {k: redact(v.strip())[:2000] for k, v in {"name": name, "owner": owner, "notes": notes}.items() if v is not None}
        if name is not None and not changes["name"]:
            raise invalid("A server needs a name.")
        if tags is not None:
            changes["tags"] = dumps(sorted({redact(t.strip())[:40] for t in tags if t.strip()})[:20])
        with self.db.tx():
            self.require(server_id)
            if changes:
                self.db.update("servers", {"id": server_id}, changes)
                self.audit.record(actor, "inventory.describe", server_id, changed=sorted(changes))

    def delete(self, server_id: str, actor: str) -> None:
        with self.db.tx():
            row = self.require(server_id)
            if self.db.value("SELECT COUNT(*) FROM declarations WHERE server_id = ? AND gone_at IS NULL AND scope != 'manual'", (server_id,)):
                raise conflict("A client still declares this server. Retire it instead, or remove it from the client first.", code="still_declared")
            for ident in self.db.all("SELECT id FROM declarations WHERE server_id = ?", (server_id,)):
                self.vault.delete(f"declaration:{ident['id']}")
            self.db.execute("DELETE FROM servers WHERE id = ?", (server_id,))
            self.audit.record(actor, "inventory.delete", server_id, name=row["name"], identity=row["identity"])

    # -- reading ---------------------------------------------------------------------

    def require(self, server_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM servers WHERE id = ?", (server_id,))
        if row is None:
            raise not_found("server", server_id)
        changed = row["status"] == "approved" and not all(d["approved"] for d in self.declarations(server_id))
        return {**row, "status": "changed" if changed else row["status"], "tags": loads(row["tags"])}

    def declarations(self, server_id: str | None = None, *, gone: bool = False) -> list[dict[str, Any]]:
        rows = self.db.all(
            f"{_DECLARATIONS} WHERE (? IS NULL OR d.server_id = ?) AND (? = 1 OR d.gone_at IS NULL) ORDER BY d.client, d.path, d.name",
            (server_id, server_id, int(gone)),
        )
        return list(map(_declaration, rows))

    def declaration(self, ident: str) -> dict[str, Any]:
        row = self.db.one(f"{_DECLARATIONS} WHERE d.id = ?", (ident,))
        if row is None:
            raise not_found("declaration", ident)
        return _declaration(row)

    # -- the exact entry, for a connection -------------------------------------------

    def exact(self, ident: str) -> RawServer:
        """The entry with its real values, in memory. Refused when it is not what was recorded."""
        row = self.declaration(ident)
        if row["scope"] == "manual":
            stored = loads(self.vault.reveal(f"declaration:{ident}"))
            raw = RawServer(**{**stored, **{k: tuple(map(tuple, stored[k])) for k in ("env", "headers", "options")}, "args": tuple(stored["args"])})
            return self._recorded(raw, row)
        path = Path(row["path"])
        state, text = read_config(self.scopes.require_path("config", path))
        if text is None:
            raise conflict(f"{path} is {state} now. Run discovery again.", code="declaration_changed")
        try:
            parsed = clients.parse(clients.BY_ID[row["client"]], text, suffix=path.suffix.lower(), place=clients.place_of(path, self.scopes.places))
        except ValueError as exc:
            raise conflict(f"{path} can no longer be read: {exc}.", code="declaration_changed") from exc
        for raw in parsed.servers:
            if raw.name == row["name"] and (raw.project or "") == row["project"]:
                return self._recorded(raw, row)
        raise conflict("The entry is no longer in its file. Run discovery again.", code="declaration_changed")

    def _recorded(self, raw: RawServer, row: dict[str, Any]) -> RawServer:
        if not hmac.compare_digest(self.digest(raw), row["digest"]):
            raise conflict("The entry changed since it was recorded. Run discovery again and review the change.", code="declaration_changed")
        return raw

    def with_values(self, raw: RawServer, server_id: str, env: Mapping[str, str] | None = None) -> RawServer:
        """*raw* with references resolved from values set for this server, then from the environment.

        Only names that the entry itself refers to are looked up.
        """
        env = os.environ if env is None else env
        missing: list[str] = []

        def resolve(text: str) -> str:
            def one(match: re.Match[str]) -> str:
                name = match.group(1) or match.group(3) or match.group(4) or match.group(5)
                key = f"value:{server_id}:{name}"
                if self.vault.has(key):
                    return self.vault.reveal(key)
                if match.group(3) is None and name in env:
                    return env[name]
                if match.group(2) is not None:
                    return match.group(2)
                missing.append(name)
                return ""

            return _VARIABLE.sub(one, text)

        raw = raw.placed()
        pairs = {k: tuple((name, resolve(value)) for name, value in getattr(raw, k)) for k in ("env", "headers")}
        given = {name.lower() for name, _ in raw.headers}
        if raw.url:
            for entry in self.vault.listing():
                prefix = f"header:{server_id}:"
                if entry["name"].startswith(prefix) and entry["name"][len(prefix) :].lower() not in given:
                    pairs["headers"] += ((entry["name"][len(prefix) :], self.vault.reveal(entry["name"])),)
        try:
            result = replace(raw, args=tuple(resolve(a) for a in raw.args), url=resolve(raw.url) if raw.url else None, **pairs)
        except ValueError as exc:
            raise PlatformError("bad_value", f"A value set for this server cannot be used: {exc}.", status=409) from exc
        if missing:
            names = sorted(set(missing))
            raise PlatformError("missing_value", f"No value is set for {', '.join(names)}.", status=409, detail={"names": names})
        return result


def read_config(path: Path) -> tuple[str, str | None]:
    """(state, text) of a configuration file: "parsed", "absent", "unreadable" or "too large"."""
    try:
        if not path.exists():
            return "absent", None
        if not path.is_file():
            return "unreadable", None
        with path.open("rb") as handle:
            data = handle.read(clients.MAX_FILE + 1)
    except OSError:
        return "unreadable", None
    if len(data) > clients.MAX_FILE:
        return "too large", None
    try:
        return "parsed", data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    except UnicodeDecodeError:
        return "unreadable", None
