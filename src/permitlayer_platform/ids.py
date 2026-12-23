"""Identifiers and time. Both sort in creation order as plain strings."""

from __future__ import annotations

import secrets
import time
from datetime import UTC, datetime, timedelta

_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"  # Crockford base32: no i, l, o, u


def new_id(prefix: str) -> str:
    """``prefix_`` + 9 characters of milliseconds + 9 random ones (45 bits)."""
    stamp = int(time.time() * 1000)
    head = ""
    for _ in range(9):
        stamp, digit = divmod(stamp, 32)
        head = _ALPHABET[digit] + head
    return f"{prefix}_{head}{''.join(secrets.choice(_ALPHABET) for _ in range(9))}"


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def now() -> str:
    return iso(datetime.now(UTC))


def after(seconds: float) -> str:
    """The time *seconds* from now (negative for the past)."""
    return iso(datetime.now(UTC) + timedelta(seconds=seconds))


def parse(text: str) -> datetime:
    """An ISO 8601 time with an offset. Raises ValueError for anything else, including a naive time."""
    moment = datetime.fromisoformat(text.replace("Z", "+00:00") if text.endswith("Z") else text)
    if moment.tzinfo is None:
        raise ValueError("a time needs an offset, for example 2026-12-31T00:00:00Z")
    return moment
