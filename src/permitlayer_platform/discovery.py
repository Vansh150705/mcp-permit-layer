"""Read the client configurations inside the authorised scopes and update the inventory."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any, Iterator

from permitlayer_platform import clients, ids
from permitlayer_platform.clients import Client
from permitlayer_platform.db import dumps, loads
from permitlayer_platform.inventory import Change, Inventory, read_config
from permitlayer_platform.jobs import JobContext
from permitlayer_platform.redact import redact_obj
from permitlayer_platform.scopes import THIS_USER, normal_path


def preview(places: clients.Places) -> list[dict[str, str]]:
    """What the ``@this-user`` scope would read. Looks at nothing on disk."""
    files = [{"client": c.name, "path": str(p), "kind": "file"} for c, p in clients.known_files(places)]
    return files + [{"client": c.name, "path": str(d / "**" / n), "kind": "search"} for c, d, n in clients.known_trees(places)]


def targets(inventory: Inventory) -> Iterator[tuple[Client, Path, str]]:
    """Every file to read, once, with the client it belongs to and whether it is a user or project file."""
    places = inventory.scopes.places
    seen: set[str] = set()

    def fresh(path: Path) -> bool:
        key = str(normal_path(str(path)))
        return not (key in seen or seen.add(key))  # type: ignore[func-returns-value]

    for scope in inventory.scopes.active("config"):
        if scope.target == THIS_USER:
            for client, path in clients.known_files(places):
                if fresh(path):
                    yield client, path, "user"
            for client, directory, name in clients.known_trees(places):
                for path in clients.find_in_tree(directory, names={name}, max_depth=8):
                    if fresh(path):
                        yield client, path, "plugin"
        elif Path(scope.target).is_dir():
            for path in clients.find_in_tree(Path(scope.target)):
                client = clients.client_for(path, places)
                if client and fresh(path):
                    yield client, path, "project"
        else:
            path = Path(scope.target)
            client = clients.client_for(path, places) or clients.BY_ID["generic"]
            if fresh(path):
                yield client, path, "user"


def discover(inventory: Inventory, key: bytes, actor: str, job: JobContext | None = None) -> dict[str, Any]:
    """One pass over every authorised file. Returns counts and what changed since the last pass."""
    db = inventory.db
    files = list(targets(inventory))
    changes: list[Change] = []
    states: dict[str, int] = {}
    for number, (client, path, scope) in enumerate(files):
        if job:
            job.check()
            job.progress(number / max(1, len(files)), f"{client.name}: {path}")
        state, text = read_config(path)
        detail, settings, count = "", {}, 0
        if text is not None:
            try:
                parsed = clients.parse(client, text, suffix=path.suffix.lower())
            except ValueError as exc:
                state, detail = "malformed", str(exc)[:300]
            else:
                changes += inventory.sync_file(client, path, parsed, actor, scope=scope)
                detail, settings, count = "; ".join(parsed.problems)[:1000], parsed.settings, len(parsed.servers)
        elif state == "absent":
            changes += inventory._gone(str(path), client.id, set())
        states[state] = states.get(state, 0) + 1
        digest = hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest() if text is not None else None
        db.execute(
            "INSERT INTO config_files (path, client, digest, state, detail, servers, settings, seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(path) DO UPDATE SET client = excluded.client, digest = excluded.digest, state = excluded.state, detail = excluded.detail, "
            "servers = excluded.servers, settings = excluded.settings, seen_at = excluded.seen_at",
            (str(path), client.id, digest, state, detail, count, dumps(redact_obj(settings)), ids.now()),
        )
        if job and state in ("malformed", "unreadable", "too large"):
            job.log(f"{path}: {state}. {detail}", "warning")
    summary = {"files": len(files), "states": states, "changes": [c.as_dict() for c in changes]}
    inventory.audit.record(actor, "discovery.run", "", files=len(files), changes=len(changes))
    return summary


def config_files(inventory: Inventory) -> list[dict[str, Any]]:
    rows = inventory.db.all("SELECT * FROM config_files ORDER BY client, path")
    return [{**row, "settings": loads(row["settings"]), "client_name": clients.BY_ID[row["client"]].name if row["client"] in clients.BY_ID else row["client"]} for row in rows]
