"""Background work: a queue in the database and a few worker threads.

A job survives a restart as a record, not as work in progress: one that was
running when the server stopped is marked ``interrupted``, never silently
resumed, because its engine may already have contacted something.
"""

from __future__ import annotations

import logging
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any, Callable

from permitlayer_platform import ids
from permitlayer_platform.db import Database, dumps, loads
from permitlayer_platform.errors import PlatformError, conflict, not_found
from permitlayer_platform.redact import redact, redact_obj

log = logging.getLogger("permitlayer.jobs")
FINAL = ("succeeded", "failed", "cancelled", "interrupted")
HEARTBEAT_S = 5.0
STALE_S = 45.0
MAX_LOG_ROWS = 2000


class JobCancelled(Exception):
    pass


@dataclass
class JobContext:
    """What a job handler gets: its payload, and a way to report and to notice cancellation."""

    db: Database
    id: str
    payload: dict[str, Any]
    actor: str
    stopping: threading.Event
    _seq: int = 0
    _last: float = 0.0

    def check(self) -> None:
        """Raise JobCancelled if someone asked for that. Handlers call it between steps."""
        if self.stopping.is_set() or self.db.value("SELECT cancel_requested FROM jobs WHERE id = ?", (self.id,)):
            raise JobCancelled()

    def cancelled(self) -> bool:
        try:
            self.check()
        except JobCancelled:
            return True
        return False

    def progress(self, fraction: float, message: str) -> None:
        moment = time.monotonic()
        fraction = max(0.0, min(1.0, fraction))
        if fraction < 1.0 and moment - self._last < 0.2:
            return  # five updates a second are enough for a person
        self._last = moment
        self.db.update("jobs", {"id": self.id}, {"progress": fraction, "message": redact(message)[:500], "heartbeat_at": ids.now()})

    def log(self, message: str, level: str = "info") -> None:
        self._seq += 1
        if self._seq <= MAX_LOG_ROWS:
            text = "further messages were dropped" if self._seq == MAX_LOG_ROWS else redact(message)[:2000]
            self.db.insert("job_log", {"job_id": self.id, "seq": self._seq, "at": ids.now(), "level": level, "message": text})


Handler = Callable[[JobContext], dict[str, Any] | None]


class Jobs:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.handlers: dict[str, Handler] = {}
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._wake = threading.Condition()
        self._running: set[str] = set()

    def register(self, kind: str, handler: Handler) -> None:
        if kind in self.handlers:
            raise ValueError(f"two handlers for {kind}")
        self.handlers[kind] = handler

    # -- queue -----------------------------------------------------------------------

    def enqueue(self, kind: str, title: str, payload: dict[str, Any], actor: str, *, subject: str | None = None, unique: bool = False) -> str:
        if kind not in self.handlers:
            raise ValueError(f"no handler for {kind}")
        ident = ids.new_id("job")
        with self.db.tx():
            if unique:
                active = self.db.value("SELECT id FROM jobs WHERE kind = ? AND subject IS ? AND state IN ('queued', 'running')", (kind, subject))
                if active:
                    raise conflict("The same job is already queued or running.", code="already_running", job=active)
            self.db.insert(
                "jobs",
                {"id": ident, "kind": kind, "state": "queued", "title": redact(title)[:200], "payload": dumps(payload), "subject": subject,
                 "created_by": actor, "created_at": ids.now()},
            )  # fmt: skip
        with self._wake:
            self._wake.notify()
        return ident

    def cancel(self, ident: str) -> str:
        """Ask a job to stop. A queued one is cancelled at once; a running one at its next check."""
        with self.db.tx():
            row = self.db.one("SELECT state FROM jobs WHERE id = ?", (ident,))
            if row is None:
                raise not_found("job", ident)
            if row["state"] in FINAL:
                raise conflict(f"The job has already {row['state']}.", code="job_final")
            changes: dict[str, Any] = {"cancel_requested": 1}
            if row["state"] == "queued":
                changes |= {"state": "cancelled", "finished_at": ids.now(), "message": "Cancelled before it started"}
            self.db.update("jobs", {"id": ident}, changes)
        return "cancelled" if row["state"] == "queued" else "stopping"

    def get(self, ident: str, *, log_after: int = 0) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM jobs WHERE id = ?", (ident,))
        if row is None:
            raise not_found("job", ident)
        return {
            **row,
            "payload": loads(row["payload"]),
            "result": loads(row["result"]),
            "log": self.db.all("SELECT seq, at, level, message FROM job_log WHERE job_id = ? AND seq > ? ORDER BY seq LIMIT 500", (ident, log_after)),
        }

    def listing(self, *, limit: int = 50, active: bool = False) -> list[dict[str, Any]]:
        return self.db.all(
            "SELECT id, kind, state, title, subject, progress, message, error, created_by, created_at, started_at, finished_at FROM jobs "
            "WHERE (? = 0 OR state IN ('queued', 'running')) ORDER BY created_at DESC LIMIT ?",
            (int(active), max(1, min(limit, 200))),
        )

    # -- workers ---------------------------------------------------------------------

    def start(self, workers: int = 2) -> None:
        self._recover()
        for number in range(workers):
            thread = threading.Thread(target=self._work, name=f"job-worker-{number}", daemon=True)
            thread.start()
            self._threads.append(thread)
        beat = threading.Thread(target=self._beat, name="job-heartbeat", daemon=True)
        beat.start()
        self._threads.append(beat)

    def stop(self, timeout: float = 20.0) -> None:
        self._stop.set()
        with self._wake:
            self._wake.notify_all()
        deadline = time.monotonic() + timeout
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        self._threads.clear()

    def _recover(self) -> None:
        """Close the records of jobs whose server is gone. A live server keeps its heartbeat fresh."""
        self.db.execute(
            "UPDATE jobs SET state = 'interrupted', finished_at = ?, error = 'The server stopped while this was running.' "
            "WHERE state = 'running' AND (heartbeat_at IS NULL OR heartbeat_at < ?)",
            (ids.now(), ids.after(-STALE_S)),
        )

    def _beat(self) -> None:
        while not self._stop.wait(HEARTBEAT_S):
            for ident in list(self._running):
                self.db.update("jobs", {"id": ident}, {"heartbeat_at": ids.now()})
            self._recover()

    def _claim(self) -> dict[str, Any] | None:
        with self.db.tx():
            row = self.db.one("SELECT * FROM jobs WHERE state = 'queued' ORDER BY created_at LIMIT 1")
            if row is None:
                return None
            moment = ids.now()
            self.db.update("jobs", {"id": row["id"]}, {"state": "running", "started_at": moment, "heartbeat_at": moment, "message": "Starting"})
        return row

    def _work(self) -> None:
        while not self._stop.is_set():
            try:
                row = self._claim()
            except Exception:  # the database is briefly locked or being replaced: keep the worker alive
                log.exception("claiming a job failed")
                self._stop.wait(1.0)
                continue
            if row is None:
                with self._wake:
                    self._wake.wait(0.5)
                continue
            self.run_one(row)

    def run_one(self, row: dict[str, Any]) -> str:
        """Run a claimed job to its end and record the outcome."""
        context = JobContext(self.db, row["id"], loads(row["payload"]), row["created_by"], self._stop)
        self._running.add(row["id"])
        changes: dict[str, Any]
        try:
            context.check()
            result = self.handlers[row["kind"]](context)
            changes = {"state": "succeeded", "progress": 1.0, "message": "Done", "result": dumps(redact_obj(result or {}))}
        except JobCancelled:
            state = "interrupted" if self._stop.is_set() else "cancelled"
            changes = {"state": state, "message": "Stopped with the server" if state == "interrupted" else "Cancelled"}
        except PlatformError as exc:
            changes = {"state": "failed", "error": redact(exc.message)[:2000], "message": "Failed"}
        except Exception as exc:  # a handler's bug must not take the worker down
            log.error("job %s (%s) failed\n%s", row["id"], row["kind"], redact(traceback.format_exc()))
            changes = {"state": "failed", "error": f"Internal error: {type(exc).__name__}. The server log has the details.", "message": "Failed"}
        finally:
            self._running.discard(row["id"])
        self.db.update("jobs", {"id": row["id"]}, {**changes, "finished_at": ids.now()})
        return changes["state"]

    def drain(self) -> list[str]:
        """Run everything that is queued in the calling thread. For the command line and tests."""
        states = []
        while (row := self._claim()) is not None:
            states.append(self.run_one(row))
        return states
