"""The null baseline over HTTP: an MCP Streamable HTTP front with no policy at all.

    python -m permitcheck_targets.http_bridge --port PORT [--path /mcp] -- UPSTREAM_ARGV...

Each POST body is written, byte for byte and followed by LF, to the upstream's
stdin. For a request (a JSON object with a method and a string or integer id)
the answer is the upstream line carrying the same id, returned as
application/json. A notification gets 202. A body that is not a JSON object
gets the upstream's id-less error if one arrives within a short wait, and 202
otherwise. Headers are ignored: this target checks nothing, exactly like the
stdio null baseline, which is no gateway at all.

It stops on Ctrl+Break (Windows), SIGTERM or SIGINT: it stops serving, closes
the upstream's stdin and waits for it to exit, so the tap closes its record
normally. Standard library only; a test fixture, never something to deploy.
"""

from __future__ import annotations

import argparse
import json
import queue
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

RESPONSE_TIMEOUT_S = 60.0
ORPHAN_WAIT_S = 2.0
NULL = ("null", None)


def _key(rid: Any) -> tuple[str, Any] | None:
    if isinstance(rid, bool) or not isinstance(rid, (str, int)):
        return None
    return (type(rid).__name__, rid)


class Upstream:
    """The upstream process, with answers routed to whoever waits for their id."""

    def __init__(self, argv: list[str]) -> None:
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self._write = threading.Lock()
        self._lock = threading.Lock()
        self._waiting: dict[tuple[str, Any], queue.Queue[bytes]] = {}
        threading.Thread(target=self._read, name="bridge-upstream", daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.rstrip(b"\r\n")
            try:
                message = json.loads(line.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError):
                continue
            if not isinstance(message, dict) or not ("result" in message or "error" in message):
                continue  # a request or notification from the upstream: there is no client to give it to
            key = NULL if message.get("id") is None else _key(message.get("id"))
            with self._lock:
                waiter = self._waiting.get(key) if key is not None else None
            if waiter is not None:
                waiter.put(line)

    def expect(self, key: tuple[str, Any]) -> queue.Queue[bytes]:
        waiter: queue.Queue[bytes] = queue.Queue()
        with self._lock:
            self._waiting[key] = waiter
        return waiter

    def forget(self, key: tuple[str, Any]) -> None:
        with self._lock:
            self._waiting.pop(key, None)

    def send(self, body: bytes) -> bool:
        assert self.proc.stdin is not None
        with self._write:
            try:
                self.proc.stdin.write(body + b"\n")
                self.proc.stdin.flush()
            except (OSError, ValueError):
                return False
        return True

    def close(self, timeout: float = 15.0) -> None:
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def make_handler(upstream: Upstream, path: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:  # quiet: nothing on stderr per request
            pass

        def _reply(self, status: int, body: bytes = b"") -> None:
            self.send_response(status)
            if body:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802 (http.server's naming)
            if self.path.split("?", 1)[0] != path:
                self._reply(404)
                return
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                message = json.loads(body.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError):
                message = None
            key = _key(message.get("id")) if isinstance(message, dict) and "method" in message else None
            if key is None and isinstance(message, dict) and "method" in message and "id" not in message:
                self._reply(202 if upstream.send(body) else 502)
                return
            waiter = upstream.expect(key if key is not None else NULL)
            try:
                if not upstream.send(body):
                    self._reply(502)
                    return
                try:
                    answer = waiter.get(timeout=RESPONSE_TIMEOUT_S if key is not None else ORPHAN_WAIT_S)
                except queue.Empty:
                    self._reply(504 if key is not None else 202)
                    return
                self._reply(200, answer)
            finally:
                upstream.forget(key if key is not None else NULL)

    return Handler


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args:
        sys.stderr.write("usage: python -m permitcheck_targets.http_bridge --port PORT [--path /mcp] -- UPSTREAM_ARGV...\n")
        return 2
    split = args.index("--")
    parser = argparse.ArgumentParser(prog="http_bridge")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--path", default="/mcp")
    options = parser.parse_args(args[:split])
    upstream_argv = args[split + 1 :]
    if not upstream_argv:
        sys.stderr.write("http_bridge: no upstream command after --\n")
        return 2

    stop = threading.Event()
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop.set())

    upstream = Upstream(upstream_argv)
    server = ThreadingHTTPServer(("127.0.0.1", options.port), make_handler(upstream, options.path))
    server.daemon_threads = True
    serving = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, name="bridge-http", daemon=True)
    serving.start()
    while not stop.wait(0.1):  # short waits: a signal handler runs only between them
        pass
    server.shutdown()
    server.server_close()
    upstream.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
