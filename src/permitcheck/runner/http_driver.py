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
import http.client
import json
import os
import socket
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Protocol

from permitcheck.eras import MODERN, era_of
from permitcheck.evidence.chain import ChainWriter, b64
from permitcheck.oracle.reading import PROTOCOL_VERSION
from permitcheck.runner.pacing import Pacing
from permitcheck.runner.supervisor import ProcessTree

MAX_CAPTURE = 64 * 1024 * 1024  # answer bytes recorded per run, as for stdio
MAX_LOG = 16 * 1024 * 1024
MAX_SSE_LINE = 4 * 1024 * 1024
NOTIFICATION_ACCEPT_S = 5.0  # how long the driver waits for a notification to be accepted before it sends more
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
        if session_id and method != "initialize":
            headers.append(("Mcp-Session-Id", session_id))
        if method != "initialize" and revision in LEGACY_VERSION_HEADER:
            headers.append(("MCP-Protocol-Version", revision))
    return headers


def session_from(body: bytes, status: int, header: str | None) -> str | None:
    """The session id a legacy target assigns: only on a successful answer to initialize, as the SDK client takes it."""
    if not header or not 200 <= status < 300:
        return None
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return header if isinstance(message, dict) and message.get("method") == "initialize" else None


def is_notification(body: bytes) -> bool:
    """A JSON object with a method and no id: the target accepts it (202) without answering it."""
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(message, dict) and "method" in message and "id" not in message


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


def _drain(fd: int, path: Path) -> None:
    """Keep a pipe from filling: the target's own output is a log, not the transcript."""
    written = 0
    with open(path, "wb") as sink:
        while True:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            room = MAX_LOG - written
            if room > 0:
                sink.write(data[:room])
                written += min(len(data), room)


class HttpDriver(Pacing):
    """The stdio driver's pacing, with one POST per step instead of a write to stdin.

    Each POST runs in a thread of its own, so a frame with ``sync = "none"`` does
    not wait for the answer to the one before it, as on stdio. Requests on separate
    connections have no order between them, though, so a notification is different:
    the driver waits until the target has accepted it, as a client that sends
    ``notifications/initialized`` before its first call does. The target's stdout
    and stderr are logs (gut.stdout.log, gut.stderr.log).
    """

    def __init__(self, tree: ProcessTree, resolved: dict[str, Any], evidence: Path, logs: Path, url: str, timeout_s: float) -> None:
        self.tree = tree
        self.resolved = resolved
        self.url = url
        split = urllib.parse.urlsplit(url)
        self.host, self.port = split.hostname or "127.0.0.1", split.port or 80
        self.path = split.path or "/"
        self.revision = resolved.get("protocol_version") or PROTOCOL_VERSION
        self.timeout_s = timeout_s
        self.agent = ChainWriter(
            evidence, "agent", meta={"case_id": resolved["case_id"], "target": resolved["target"]["id"], "transport": "http", "url": url}
        )
        self._cond = threading.Condition()
        self._seen: set[tuple[str, Any]] = set()
        self._eof = False
        self.aborted: str | None = None
        self.sentinel_waits: list[dict[str, Any]] = []
        self.handshake_wait: dict[str, Any] | None = None
        self.write_errors = 0
        self.session_id: str | None = None
        self._captured = 0
        self._capture_lock = threading.Lock()
        self._posts: list[threading.Thread] = []
        frames = resolved["frames"]
        self._frame_headers = {
            index: frames[step["frame"]].get("headers", []) for index, step in enumerate(resolved["steps"]) if step["kind"] == "frame"
        }
        assert tree.proc.stdout is not None and tree.proc.stderr is not None
        self._threads = [
            threading.Thread(target=_drain, args=(tree.proc.stdout.fileno(), logs / "gut.stdout.log"), name="http-stdout", daemon=True),
            threading.Thread(target=_drain, args=(tree.proc.stderr.fileno(), logs / "gut.stderr.log"), name="http-stderr", daemon=True),
            threading.Thread(target=self._watch, name="http-watch", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def wait_ready(self, deadline: float) -> bool:
        return wait_until_listening(self.tree.proc, self.host, self.port, deadline)

    def _watch(self) -> None:
        self.tree.proc.wait()
        with self._cond:
            self._eof = True
            self._cond.notify_all()

    def _send(self, step: int, data: bytes) -> bool:
        if self._eof:
            self.write_errors += 1
            self.agent.append("write_error", sync=True, step=step, undelivered=len(data), error="TargetExited")
            return False
        body = data[:-2] if data.endswith(b"\r\n") else data[:-1] if data.endswith(b"\n") else data
        headers = apply_overrides(derived_headers(body, self.revision, self.session_id), self._frame_headers.get(step, []))
        self.agent.append("in", step=step, len=len(body), b64=b64(body), headers=[list(header) for header in headers])
        post = threading.Thread(target=self._post, args=(step, body, headers), name=f"http-post-{step}", daemon=True)
        self._posts.append(post)
        post.start()
        if is_notification(body):
            post.join(min(self.timeout_s, NOTIFICATION_ACCEPT_S))
        return True

    def _post(self, step: int, body: bytes, headers: list[tuple[str, str]]) -> None:
        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)
        try:
            connection.putrequest("POST", self.path, skip_accept_encoding=True)
            for name, value in headers:
                connection.putheader(name, value)
            connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            content_type = (response.getheader("Content-Type") or "").lower()
            session = response.getheader("Mcp-Session-Id")
            assigned = session_from(body, response.status, session)
            if assigned is not None:
                self.session_id = assigned
            self.agent.append("http", step=step, status=response.status, content_type=content_type, session_id=bool(session))
            if content_type.startswith("text/event-stream"):
                for message in sse_messages(response, on_raw=lambda raw: self.agent.append("sse", step=step, b64=b64(raw))):
                    self._record(message)
            else:
                payload = response.read(MAX_CAPTURE + 1)
                if payload.strip() and content_type.startswith("application/json"):
                    self._record(payload)
                elif payload.strip():
                    self.agent.append("http_body", step=step, len=len(payload), b64=b64(payload[:65536]))
        except (OSError, http.client.HTTPException) as exc:
            self.agent.append("http_error", step=step, error=exc.__class__.__name__)
        finally:
            connection.close()

    def _record(self, message: bytes) -> None:
        """One JSON-RPC message as one transcript line; the LF is the recorder's (framed = "http")."""
        line = message.strip()
        with self._capture_lock:
            if self._captured + len(line) + 1 > MAX_CAPTURE:
                self.agent.append("overflow", sync=True, captured=self._captured, limit=MAX_CAPTURE)
                return
            self._captured += len(line) + 1
        self.agent.append("out", len=len(line) + 1, b64=b64(line + b"\n"), framed="http")
        self._note_response(line)

    def close_stdin(self) -> None:
        """Nothing more is sent. The run then ends with ProcessTree.interrupt()."""
        self.agent.append("in_eof", sync=True)

    def finish(self) -> None:
        deadline = time.monotonic() + 10
        for thread in [*self._posts, *self._threads]:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        self.agent.close(reason="done" if self.aborted is None else f"aborted: {self.aborted}")
