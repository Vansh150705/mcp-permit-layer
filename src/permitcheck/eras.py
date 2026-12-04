"""MCP protocol eras: how a connection starts and where a request's version lives.

**Modern** (revision 2026-07-28) has no connection handshake. Every request
carries its protocol version and client capabilities in ``params._meta``
(wire-model M-6), and ``server/discover`` replaces ``initialize``.

**Legacy** (revisions 2025-11-25 and earlier) opens each connection with an
``initialize`` request, whose answer fixes the version for the whole
connection, followed by a ``notifications/initialized`` notification. Requests
carry no version of their own.

A target profile lists the revisions it speaks (``[supports] revisions``). A
run tests one of them, so one era. The runner, the resolved case and the oracle
all take the era from that revision; nothing else decides it.
"""

from __future__ import annotations

MODERN = "modern"
LEGACY = "legacy"
ERAS = (MODERN, LEGACY)

MODERN_REVISIONS = ("2026-07-28",)
LEGACY_REVISIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
REVISIONS = MODERN_REVISIONS + LEGACY_REVISIONS


def era_of(revision: str) -> str:
    """The era a protocol revision belongs to. An unknown revision is an error, never a guess."""
    if revision in MODERN_REVISIONS:
        return MODERN
    if revision in LEGACY_REVISIONS:
        return LEGACY
    raise ValueError(f"unknown MCP protocol revision {revision!r}; known: {list(REVISIONS)}")
