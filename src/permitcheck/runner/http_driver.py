"""Drive a target over MCP Streamable HTTP: one POST per frame (decision D-32).

The stdio driver writes each step's bytes to the target's stdin and records its
stdout. Over HTTP the target is a local server on a port the runner picked, and
each step is one POST of exactly the frame's bytes (its line terminator
dropped). The headers are the ones a consistent client derives from that body,
unless the case replaces them (``headers`` on a frame, for header/body desync
cases). Every JSON-RPC message the target answers with, whether in a JSON body
or in a Server-Sent Events stream, is recorded in the agent transcript as one
line, so the oracle reads an HTTP transcript exactly like a stdio one.

This module is standard library only, like the rest of the permitcheck core.
"""

from __future__ import annotations

import base64
import json
import socket
import time
from typing import Any, Protocol

from permitcheck.eras import MODERN, era_of

MAX_SSE_LINE = 4 * 1024 * 1024
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
# MCP-Protocol-Version on legacy requests exists from 2025-06-18 on; earlier revisions send none.
LEGACY_VERSION_HEADER = ("2025-06-18", "2025-11-25")
# Method -> the params member that the Mcp-Name header mirrors (2026-07-28 Streamable HTTP).
NAME_BEARING = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
# Headers the driver owns: a case may not replace them, or the request would not be HTTP.
RESERVED = {"host", "content-length", "transfer-encoding", "connection"}


def encode_header_value(value: str) -> str:
    """The value as an MCP header carries it: plain visible ASCII, otherwise =?base64?...?=."""
    if value and value == value.strip() and all(0x20 <= ord(c) <= 0x7E for c in value):
        return value
    return "=?base64?" + base64.b64encode(value.encode("utf-8")).decode("ascii") + "?="


def derived_headers(body: bytes, revision: str, session_id: str | None) -> list[tuple[str, str]]:
    """The headers a consistent client sends with *body*.

    Modern (2026-07-28): MCP-Protocol-Version from the body's own ``_meta``
    (the run's revision when it has none), Mcp-Method, and Mcp-Name for the
    methods that name a tool, prompt or resource. Legacy: the session id the
    target assigned at initialize, and MCP-Protocol-Version after the handshake
    from 2025-06-18 on. A body that is not a JSON object gets the base headers
    only.
    """
    headers = [("Content-Type", "application/json"), ("Accept", "application/json, text/event-stream")]
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        message = None
    message = message if isinstance(message, dict) else {}
    method = message.get("method") if isinstance(message.get("method"), str) else None
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    if era_of(revision) == MODERN:
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        version = meta.get(PROTOCOL_VERSION_KEY)
        headers.append(("MCP-Protocol-Version", version if isinstance(version, str) else revision))
        if method is not None:
            headers.append(("Mcp-Method", method))
            name = params.get(NAME_BEARING.get(method, ""))
            if isinstance(name, str):
                headers.append(("Mcp-Name", encode_header_value(name)))
    else:
        if session_id:
            headers.append(("Mcp-Session-Id", session_id))
        if method != "initialize" and revision in LEGACY_VERSION_HEADER:
            headers.append(("MCP-Protocol-Version", revision))
    return headers


def apply_overrides(headers: list[tuple[str, str]], overrides: list[list[str]]) -> list[tuple[str, str]]:
    """A case's frame headers replace derived ones of the same name; an empty value removes one."""
    result = list(headers)
    for name, value in overrides:
        if name.lower() in RESERVED:
            continue
        result = [(n, v) for n, v in result if n.lower() != name.lower()]
        if value != "":
            result.append((name, value))
    return result


class _LineReader(Protocol):
    def readline(self, size: int = ..., /) -> bytes: ...


def sse_messages(stream: _LineReader, on_raw: Any = None) -> list[bytes]:
    """Read a Server-Sent Events body to its end; return each event's data, one message per event.

    Data lines are joined with a space: JSON allows whitespace between tokens and
    no raw newline inside a string, so the message means the same and stays one
    transcript line. *on_raw* receives every raw line, for the evidence.
    """
    messages: list[bytes] = []
    data: list[bytes] = []
    while True:
        line = stream.readline(MAX_SSE_LINE)
        if not line:
            break
        if on_raw is not None:
            on_raw(line)
        line = line.rstrip(b"\r\n")
        if not line:
            if data:
                messages.append(b" ".join(data))
                data = []
            continue
        if line.startswith(b":"):
            continue
        field, _, value = line.partition(b":")
        if field == b"data":
            data.append(value[1:] if value.startswith(b" ") else value)
    if data:
        messages.append(b" ".join(data))
    return messages


class _Exits(Protocol):
    def poll(self) -> int | None: ...


def wait_until_listening(proc: _Exits, host: str, port: int, deadline: float) -> bool:
    """True once something accepts TCP connections on *port*; False if *proc* exits or time runs out."""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False
