"""SQLite access: one connection per thread, explicit write transactions, JSON columns.

WAL mode lets readers work while a writer commits, and lets a gateway in
another process share the file. Writers take the lock up front
(``BEGIN IMMEDIATE``) so that a read-then-write in ``tx()`` is atomic, which the
hash chains and single-use grants rely on.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

from permitlayer_platform import ids
from permitlayer_platform.errors import PlatformError
from permitlayer_platform.schema import MIGRATIONS

BUSY_TIMEOUT_MS = 15_000
_NAME = re.compile(r"[a-z][a-z0-9_]{0,40}\Z")


def dumps(value: Any) -> str:
    """Compact JSON with sorted keys: equal values give equal text, which digests rely on."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def loads(text: str | None) -> Any:
    return None if text is None else json.loads(text)


class Database:
    def __init__(self, path: str | Path, created: Callable[["Database"], None] | None = None) -> None:
        """Open the database, or create it. *created* then runs in the same transaction, so what it writes is there from the start."""
        self.path = str(path)
        self._local = threading.local()
        self._all: list[sqlite3.Connection] = []
        self._lock = threading.Lock()
        self._migrate(created)

    # -- connections -----------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        connection = getattr(self._local, "connection", None)
        if connection is None:
            # check_same_thread is off only so close() may close every connection at shutdown.
            connection = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None, check_same_thread=False)
            connection.row_factory = sqlite3.Row
            connection.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            self._local.connection = connection
            self._local.depth = 0
            with self._lock:
                self._all.append(connection)
        return connection

    def close(self) -> None:
        with self._lock:
            for connection in self._all:
                connection.close()
            self._all.clear()
        self._local = threading.local()

    def _migrate(self, created: Callable[["Database"], None] | None) -> None:
        with self.tx() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > len(MIGRATIONS):
                raise PlatformError(
                    "database_newer",
                    f"The database was written by a newer version (schema {version}, this one knows {len(MIGRATIONS)}). Update before opening it.",
                    status=500,
                )
            for number in range(version, len(MIGRATIONS)):
                for statement in MIGRATIONS[number].split(";"):
                    if statement.strip():
                        connection.execute(statement)
                connection.execute(f"PRAGMA user_version={number + 1}")
            if version == 0 and created:
                created(self)

    # -- statements ------------------------------------------------------------------

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """A write transaction. Nested use joins the outer one."""
        connection = self._connect()
        if self._local.depth:
            self._local.depth += 1
            try:
                yield connection
            finally:
                self._local.depth -= 1
            return
        connection.execute("BEGIN IMMEDIATE")
        self._local.depth = 1
        try:
            yield connection
        except BaseException:
            connection.execute("ROLLBACK")
            raise
        else:
            connection.execute("COMMIT")
        finally:
            self._local.depth = 0

    def execute(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> int:
        """Run one write statement; return the number of rows it changed."""
        return self._connect().execute(sql, params).rowcount

    def all(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> list[dict[str, Any]]:
        return [dict(row) for row in self._connect().execute(sql, params)]

    def one(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> dict[str, Any] | None:
        row = self._connect().execute(sql, params).fetchone()
        return None if row is None else dict(row)

    def value(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> Any:
        row = self._connect().execute(sql, params).fetchone()
        return None if row is None else row[0]

    def insert(self, table: str, row: dict[str, Any]) -> None:
        """Insert *row*. Table and column names come from this package's code, never from input; ``_names`` makes sure."""
        columns = ", ".join(_names(table, *row)[1:])
        marks = ", ".join(f":{name}" for name in row)
        self._connect().execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", row)

    def update(self, table: str, where: dict[str, Any], changes: dict[str, Any]) -> int:
        _names(table, *where, *changes)
        sets = ", ".join(f"{name} = :set_{name}" for name in changes)
        conditions = " AND ".join(f"{name} = :where_{name}" for name in where)
        params = {f"set_{k}": v for k, v in changes.items()} | {f"where_{k}": v for k, v in where.items()}
        return self._connect().execute(f"UPDATE {table} SET {sets} WHERE {conditions}", params).rowcount

    # -- settings --------------------------------------------------------------------

    def setting(self, key: str, default: Any = None) -> Any:
        text = self.value("SELECT value FROM settings WHERE key = ?", (key,))
        return default if text is None else json.loads(text)

    def set_setting(self, key: str, value: Any, actor: str) -> None:
        self.execute(
            "INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
            (key, dumps(value), ids.now(), actor),
        )


def _names(*names: str) -> tuple[str, ...]:
    """Identifiers cannot be bound as parameters, so only plain ones are ever put into a statement."""
    for name in names:
        if not _NAME.match(name):
            raise ValueError(f"not a table or column name: {name!r}")
    return names


def like(text: str) -> str:
    """A LIKE pattern that finds *text* literally. Use with ``ESCAPE '\\'``."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"
