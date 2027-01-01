"""Secrets the platform has to keep: AI provider keys, webhook secrets, upstream credentials.

AES-256-GCM, with the entry's name as associated data so that a sealed value
cannot be moved to another name. Values leave only through ``reveal``, which
callers use at the moment of a connection; the API never returns one.
"""

from __future__ import annotations

import os
from typing import Any

from permitlayer_platform import ids
from permitlayer_platform.db import Database
from permitlayer_platform.errors import PlatformError, invalid, not_found
from permitlayer_platform.redact import describe_value

MAX_LENGTH = 65_536


class Vault:
    def __init__(self, db: Database, key: bytes) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.db = db
        self._cipher = AESGCM(key)

    def put(self, name: str, value: str, actor: str) -> None:
        if not name or len(name) > 200:
            raise invalid("A secret needs a name of at most 200 characters.")
        if not value or len(value) > MAX_LENGTH:
            raise invalid(f"A secret must have between 1 and {MAX_LENGTH} characters.")
        nonce = os.urandom(12)
        sealed = self._cipher.encrypt(nonce, value.encode("utf-8"), name.encode("utf-8"))
        moment = ids.now()
        with self.db.tx():
            self.db.execute(
                "INSERT INTO vault (name, nonce, sealed, kind, length, created_at, created_by, rotated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET nonce = excluded.nonce, sealed = excluded.sealed, kind = excluded.kind, "
                "length = excluded.length, rotated_at = excluded.rotated_at",
                (name, nonce, sealed, describe_value(name, value).secret_kind, len(value), moment, actor, moment),
            )

    def reveal(self, name: str) -> str:
        from cryptography.exceptions import InvalidTag

        row = self.db.one("SELECT nonce, sealed FROM vault WHERE name = ?", (name,))
        if row is None:
            raise not_found("secret", name)
        try:
            return self._cipher.decrypt(row["nonce"], row["sealed"], name.encode("utf-8")).decode("utf-8")
        except InvalidTag as exc:
            raise PlatformError("vault_damaged", f"The secret {name!r} cannot be opened: it was changed, or the vault key was replaced.", status=500) from exc

    def has(self, name: str) -> bool:
        return self.db.value("SELECT 1 FROM vault WHERE name = ?", (name,)) is not None

    def delete(self, name: str) -> bool:
        return self.db.execute("DELETE FROM vault WHERE name = ?", (name,)) > 0

    def listing(self) -> list[dict[str, Any]]:
        """Everything about the entries except their values."""
        return self.db.all("SELECT name, kind, length, created_at, created_by, rotated_at FROM vault ORDER BY name")
