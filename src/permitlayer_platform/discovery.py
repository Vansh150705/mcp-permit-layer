"""Read the client configurations inside the authorised scopes and update the inventory."""

from __future__ import annotations

import hashlib
import hmac
import logging
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from permitlayer_platform import clients, ids
from permitlayer_platform.clients import Place
from permitlayer_platform.db import dumps, loads
from permitlayer_platform.errors import PlatformError
from permitlayer_platform.inventory import Change, Inventory, read_config
from permitlayer_platform.jobs import JobContext
from permitlayer_platform.redact import redact, redact_obj, storable
from permitlayer_platform.scopes import THIS_USER, real_path

log = logging.getLogger("permitlayer.discovery")


def preview(places: clients.Places) -> list[dict[str, str]]:
    """What the ``@this-user`` scope would read. Looks at nothing on disk."""
    files = [{"client": c.name, "path": str(p), "kind": "file"} for c, p in clients.known_files(places)]
    return files + [{"client": c.name, "path": str(d / "**" / n), "kind": "search"} for c, d, n in clients.known_trees(places)]


def targets(inventory: Inventory, left_out: list[str] | None = None) -> Iterator[tuple[Place, Path]]:
    """Every file to look at, once, and whose it is. Whether it may be read is decided when it is."""
    places = inventory.scopes.places

    def candidates() -> Iterator[Path]:
        for scope in inventory.scopes.active("config"):
            if scope.target == THIS_USER:
                yield from (path for _, path in clients.known_files(places))
                for _, directory, name in clients.known_trees(places):
                    yield from clients.find_in_tree(directory, names={name}, max_depth=8, left_out=left_out)
            elif Path(scope.target).is_dir():
                yield from clients.find_in_tree(Path(scope.target), left_out=left_out)
            else:
                yield Path(scope.target)

    seen: set[Path] = set()
    for path in candidates():
        try:
            real = real_path(path)
        except PlatformError:  # the reason is reported when it is read
            real = path
        if real not in seen:
            seen.add(real)
            yield clients.place_of(path, places) or Place(clients.BY_ID["generic"], "user"), path


@dataclass
class _Outcome:
    state: str  # "parsed", "absent", "unreadable", "too large" or "malformed"
    detail: str = ""
    text: str | None = None
    settings: dict[str, Any] = field(default_factory=dict)
    servers: int = 0
    changes: list[Change] = field(default_factory=list)


def _read(inventory: Inventory, place: Place, path: Path, actor: str) -> _Outcome:
    """Take one file into the inventory, if it may and can be read, and say what became of it."""
    try:
        state, text = read_config(inventory.scopes.require_path("config", path))
    except PlatformError as exc:
        return _Outcome("unreadable", exc.message)
    if text is None:
        return _Outcome(state, changes=inventory.close_file(str(path), place.client.id) if state == "absent" else [])
    try:
        parsed = clients.parse(place.client, text, suffix=path.suffix.lower(), place=place)
    except ValueError as exc:
        return _Outcome("malformed", str(exc), text)
    changes = inventory.sync_file(place.client, path, parsed, actor)
    detail = "; ".join(parsed.problems)
    if len(detail) > 900:  # only the beginning is kept
        detail = f"{len(parsed.problems)} problems: {detail}"
    return _Outcome(state, detail, text, parsed.settings, len(parsed.servers), changes)


def discover(inventory: Inventory, key: bytes, actor: str, job: JobContext | None = None) -> dict[str, Any]:
    """One pass over every authorised file. Returns counts, what changed since the last pass, and what was not looked at."""
    db = inventory.db
    left_out: list[str] = []
    files = list(targets(inventory, left_out))
    changes: list[Change] = []
    states: dict[str, int] = {}
    for number, (place, path) in enumerate(files):
        shown = storable(str(path))
        if job:
            job.check()
            job.progress(number / max(1, len(files)), f"{place.client.name}: {shown}")
        try:
            outcome = _read(inventory, place, path, actor)
        except Exception as exc:  # a mistake in this program must not hide the other files
            log.error("reading %s failed\n%s", shown, redact(traceback.format_exc()))
            outcome = _Outcome("unreadable", f"Internal error: {type(exc).__name__}")
        changes += outcome.changes
        state, detail = outcome.state, redact(outcome.detail)[:1000]
        states[state] = states.get(state, 0) + 1
        digest = hmac.new(key, outcome.text.encode("utf-8"), hashlib.sha256).hexdigest() if outcome.text is not None else None
        db.execute(
            "INSERT INTO config_files (path, client, digest, state, detail, servers, settings, seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(path) DO UPDATE SET client = excluded.client, digest = excluded.digest, state = excluded.state, detail = excluded.detail, "
            "servers = excluded.servers, settings = excluded.settings, seen_at = excluded.seen_at",
            (shown, place.client.id, digest, state, detail, outcome.servers, dumps(redact_obj(outcome.settings)), ids.now()),
        )
        if job and state in ("malformed", "unreadable", "too large"):
            job.log(f"{shown}: {state}. {detail}", "warning")
    for number, reason in enumerate(left_out):
        if job and number < 50:
            job.log(f"Not searched: {reason}", "warning")
    inventory.audit.record(actor, "discovery.run", "", files=len(files), changes=len(changes), left_out=len(left_out))
    return {"files": len(files), "states": states, "changes": [c.as_dict() for c in changes], "left_out": [storable(reason) for reason in left_out[:50]]}


def config_files(inventory: Inventory) -> list[dict[str, Any]]:
    rows = inventory.db.all("SELECT * FROM config_files ORDER BY client, path")
    return [{**row, "settings": loads(row["settings"]), "client_name": clients.BY_ID[row["client"]].name if row["client"] in clients.BY_ID else row["client"]} for row in rows]
