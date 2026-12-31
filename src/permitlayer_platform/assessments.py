"""Assessments: a selection of engines run against one server, with the state of each kept.

A partial result looks partial. Every engine ends as ``done``, ``partial``
(something was left out), ``skipped`` (with the reason) or ``failed``; findings
are closed as fixed only by an engine that looked at everything it looks at.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from permitlayer_platform import engines, ids
from permitlayer_platform.db import dumps, loads
from permitlayer_platform.errors import PlatformError, invalid, not_found
from permitlayer_platform.jobs import JobCancelled, JobContext
from permitlayer_platform.redact import redact, redact_obj
from permitlayer_platform.rules import SEVERITIES
from permitlayer_platform.scopes import normal_path

if TYPE_CHECKING:
    from permitlayer_platform.services import Services

MAX_ARTIFACT = 4 * 1024 * 1024
PROFILES: dict[str, dict[str, Any]] = {
    "configuration": {"title": "Configuration", "summary": "Only what clients have on file. Touches neither code nor server.", "engines": ["launch"]},
    "static": {
        "title": "Static", "summary": "Configuration, source code, secrets and dependencies. The server is not started.",
        "engines": ["launch", "source", "secrets", "supply-chain"],
    },
    "standard": {
        "title": "Standard", "summary": "Everything static, then a connection that lists tools and checks identity and protocol behaviour. No tool is called.",
        "engines": ["launch", "source", "secrets", "supply-chain", "surface", "identity", "protocol"],
    },
    "active": {
        "title": "Active", "summary": "Standard plus malformed messages. Needs a scope with active tests allowed.",
        "engines": ["launch", "source", "secrets", "supply-chain", "surface", "identity", "protocol"], "options": {"active": True},
    },
}  # fmt: skip


class Assessments:
    def __init__(self, services: "Services") -> None:
        self.services = services
        self.db = services.db
        self.engines = engines.load()
        services.jobs.register("assess", self._run)

    def profiles(self) -> list[dict[str, Any]]:
        return [{"id": k, **v, "engines": [e for e in v["engines"] if e in self.engines]} for k, v in PROFILES.items()]

    def create(self, server_id: str, actor: str, *, profile: str = "standard", only: list[str] | None = None, options: dict[str, Any] | None = None) -> dict[str, str]:
        server = self.services.inventory.require(server_id)
        if only is None:
            if profile not in PROFILES:
                raise invalid(f"Unknown profile {profile!r}.")
            chosen = [e for e in PROFILES[profile]["engines"] if e in self.engines]
            options = {**PROFILES[profile].get("options", {}), **(options or {})}
        else:
            unknown = sorted(set(only) - set(self.engines))
            if unknown or not only:
                raise invalid(f"Unknown engines: {', '.join(unknown)}." if unknown else "Choose at least one engine.")
            profile, chosen, options = "custom", [e for e in self.engines if e in only], options or {}
        ident = ids.new_id("asm")
        with self.db.tx():
            self.db.insert(
                "assessments",
                {"id": ident, "server_id": server_id, "title": f"{profile.capitalize()} assessment of {server['name']}", "profile": profile,
                 "engines": dumps(chosen), "options": dumps(options), "state": "queued", "created_by": actor, "created_at": ids.now()},
            )  # fmt: skip
            for name in chosen:
                self.db.insert("engine_runs", {"assessment_id": ident, "engine": name, "state": "waiting"})
            job = self.services.jobs.enqueue("assess", f"Assess {server['name']}", {"assessment": ident}, actor, subject=server_id, unique=True)
            self.db.update("assessments", {"id": ident}, {"job_id": job})
            self.services.audit.record(actor, "assessment.create", server_id, assessment=ident, engines=chosen, options=options)
        return {"assessment": ident, "job": job}

    # -- running ---------------------------------------------------------------------

    def _run(self, job: JobContext) -> dict[str, Any]:
        ident = job.payload["assessment"]
        row = self.db.one("SELECT * FROM assessments WHERE id = ?", (ident,))
        if row is None:
            raise not_found("assessment", ident)
        chosen, options = loads(row["engines"]), loads(row["options"])
        self.db.update("assessments", {"id": ident}, {"state": "running", "started_at": ids.now()})
        totals = {"new": 0, "reopened": 0, "unchanged": 0, "fixed": 0}
        states: dict[str, str] = {}
        try:
            for number, name in enumerate(chosen):
                job.check()
                job.progress(number / len(chosen), self.engines[name].title)
                states[name] = self._engine(job, row, name, options, totals)
        except JobCancelled:
            self._finish(ident, "cancelled", states, totals)
            raise
        state = "completed" if all(s in ("done", "skipped") for s in states.values()) and "done" in states.values() else "partial" if "done" in states.values() or "partial" in states.values() else "failed"
        return self._finish(ident, state, states, totals)

    def _engine(self, job: JobContext, row: dict[str, Any], name: str, options: dict[str, Any], totals: dict[str, int]) -> str:
        spec, ident, server_id = self.engines[name], row["id"], row["server_id"]
        where = {"assessment_id": ident, "engine": name}
        self.db.update("engine_runs", where, {"state": "running", "started_at": ids.now()})
        state, reason, stats = "failed", "", {}
        try:
            context = engines.EngineContext(
                self.services, self.services.inventory.require(server_id), self.services.inventory.declarations(server_id), options, ident, job,
                self.source_for(server_id, options),
            )  # fmt: skip
            if spec.needs == "source" and context.source is None:
                raise engines.Skip("No authorised source directory is known for this server.")
            result = spec.run(context)
            state, reason, stats = "done" if result.complete else "partial", " ".join(result.notes), result.stats
            counts = self.services.findings.sync(server_id, name, ident, result.findings, complete=result.complete)
            for key, number in counts.items():
                totals[key] += number
            for title, media_type, body in result.artifacts:
                self.db.insert(
                    "artifacts",
                    {"id": ids.new_id("art"), "assessment_id": ident, "engine": name, "name": redact(title), "media_type": media_type,
                     "body": redact(body)[:MAX_ARTIFACT], "created_at": ids.now()},
                )  # fmt: skip
            job.log(f"{spec.title}: {len(result.findings)} findings, {counts['new']} new.")
        except engines.Skip as exc:
            state, reason = "skipped", str(exc)
            job.log(f"{spec.title}: skipped. {exc}")
        except JobCancelled:
            self.db.update("engine_runs", where, {"state": "cancelled", "finished_at": ids.now()})
            raise
        except PlatformError as exc:
            # A missing authorisation or value is a condition to fix, not a fault of the engine.
            state = "skipped" if exc.status in (403, 409) else "failed"
            reason = exc.message
            job.log(f"{spec.title}: {state}. {exc.message}", "warning")
        except Exception as exc:
            reason = f"Internal error: {type(exc).__name__}"
            job.log(f"{spec.title} failed: {type(exc).__name__}: {exc}", "error")
            self.services.log_exception(f"engine {name}")
        self.db.update("engine_runs", where, {"state": state, "reason": redact(reason)[:2000], "stats": dumps(redact_obj(stats)), "finished_at": ids.now()})
        return state

    def _finish(self, ident: str, state: str, states: dict[str, str], totals: dict[str, int]) -> dict[str, Any]:
        severities = {
            r["severity"]: r["n"]
            for r in self.db.all("SELECT severity, COUNT(*) AS n FROM findings WHERE assessment_id = ? AND state IN ('open', 'confirmed') GROUP BY severity", (ident,))
        }
        summary = {"engines": states, "changes": totals, "severities": {s: severities.get(s, 0) for s in SEVERITIES}}
        self.db.update("assessments", {"id": ident}, {"state": state, "finished_at": ids.now(), "summary": dumps(summary)})
        return {"assessment": ident, "state": state, **summary}

    # -- inputs ----------------------------------------------------------------------

    def source_for(self, server_id: str, options: dict[str, Any]) -> Path | None:
        """The directory with the server's code: the one asked for, or the one its command names, inside a source scope."""
        scopes = self.services.scopes
        if options.get("source"):
            return scopes.require_path("source", normal_path(options["source"]))
        server = self.services.inventory.require(server_id)
        if not server["source_path"]:
            return None
        try:
            path = Path(server["source_path"]).expanduser()
            if not path.is_absolute() or not scopes.allows_path("source", path) or not path.exists():
                return None
        except (PlatformError, OSError, ValueError):
            return None
        if path.is_dir():
            return path.resolve()
        # A script stands for its project: the nearest parent with a manifest that is still inside the scope.
        for parent in list(path.resolve().parents)[:6]:
            if not scopes.allows_path("source", parent):
                break
            if any((parent / name).is_file() for name in ("package.json", "pyproject.toml", "requirements.txt", "setup.py", "go.mod", "Cargo.toml")):
                return parent
        return path.resolve().parent if scopes.allows_path("source", path.resolve().parent) else None

    # -- reading ---------------------------------------------------------------------

    def get(self, ident: str) -> dict[str, Any]:
        row = self.db.one("SELECT a.*, s.name AS server_name FROM assessments a LEFT JOIN servers s ON s.id = a.server_id WHERE a.id = ?", (ident,))
        if row is None:
            raise not_found("assessment", ident)
        runs = self.db.all("SELECT * FROM engine_runs WHERE assessment_id = ?", (ident,))
        order = {name: n for n, name in enumerate(loads(row["engines"]))}
        return {
            **row, "engines": loads(row["engines"]), "options": loads(row["options"]), "summary": loads(row["summary"]),
            "runs": [{**r, "stats": loads(r["stats"]), "title": self.engines[r["engine"]].title if r["engine"] in self.engines else r["engine"]}
                     for r in sorted(runs, key=lambda r: order.get(r["engine"], 99))],
            "artifacts": self.db.all("SELECT id, engine, name, media_type, length(body) AS size FROM artifacts WHERE assessment_id = ?", (ident,)),
        }  # fmt: skip

    def artifact(self, ident: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM artifacts WHERE id = ?", (ident,))
        if row is None:
            raise not_found("artifact", ident)
        return row

    def listing(self, *, server_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.all(
            "SELECT a.id, a.server_id, s.name AS server_name, a.title, a.profile, a.engines, a.state, a.job_id, a.created_by, a.created_at, a.started_at, "
            "a.finished_at, a.summary FROM assessments a LEFT JOIN servers s ON s.id = a.server_id WHERE (? = '' OR a.server_id = ?) ORDER BY a.created_at DESC LIMIT ?",
            (server_id, server_id, max(1, min(limit, 500))),
        )
        return [{**r, "engines": loads(r["engines"]), "summary": loads(r["summary"])} for r in rows]

    def coverage(self, server_id: str) -> dict[str, dict[str, Any]]:
        """For each engine, its last run against this server: what the picture is based on."""
        rows = self.db.all(
            "SELECT r.engine, r.state, r.reason, r.finished_at, r.stats, r.assessment_id FROM engine_runs r JOIN assessments a ON a.id = r.assessment_id "
            "WHERE a.server_id = ? AND r.finished_at IS NOT NULL ORDER BY r.finished_at",
            (server_id,),
        )
        latest: dict[str, dict[str, Any]] = {}
        for row in rows:
            entry = {**row, "stats": loads(row["stats"])}
            if row["state"] in ("done", "partial"):
                latest[row["engine"]] = {**entry, "last_good_at": row["finished_at"]}
            else:
                latest[row["engine"]] = {**entry, "last_good_at": latest.get(row["engine"], {}).get("last_good_at")}
        return latest
