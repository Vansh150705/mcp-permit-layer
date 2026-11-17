"""The reference gateway as a process: drain limits, queue bound, in-flight ids, cancellation.

These behaviours have no clean catalogue case (a sentinel's LF ends any drain,
and queue pressure needs bursts), so they are tested directly against a
scripted upstream that logs every request the gateway forwards.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tests.conftest import PROCS, PY

META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
POLICY = """schema = "permitlayer/policy/v0"
principal = "p"
default = "deny"
[tools.echo.arguments.text]
type = "string"
[tools.echo.arguments.delay_ms]
type = "integer"
min = 0
max = 30000
"""


def call(rid, text, delay=0) -> bytes:
    params = {"name": "echo", "arguments": {"text": text, "delay_ms": delay}, "_meta": META}
    return (json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": params}) + "\n").encode()


class Gateway:
    def __init__(self, tmp: Path) -> None:
        (tmp / "audit").mkdir()
        (tmp / "policy.toml").write_text(POLICY, encoding="utf-8")
        (tmp / "key").write_text("00" * 32, encoding="ascii")
        self.forwarded_log = tmp / "forwarded.jsonl"
        argv = [PY, "-m", "permitlayer.gateway", "--policy", str(tmp / "policy.toml"), "--audit-dir", str(tmp / "audit"),
                "--audit-hmac-key-file", str(tmp / "key"), "--", sys.executable, str(PROCS / "fake_upstream.py"), str(self.forwarded_log)]  # fmt: skip
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.lines: list[tuple[float, dict]] = []
        self.started = time.monotonic()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.proc.stdout:  # type: ignore[union-attr]
            self.lines.append((time.monotonic() - self.started, json.loads(line)))

    def send(self, data: bytes) -> None:
        self.proc.stdin.write(data)  # type: ignore[union-attr]
        self.proc.stdin.flush()  # type: ignore[union-attr]

    def wait_for(self, predicate, timeout: float = 20.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    def by_id(self, rid):
        return [m for _, m in self.lines if m.get("id") == rid]

    def forwarded(self) -> list[dict]:
        if not self.forwarded_log.exists():
            return []
        return [json.loads(line) for line in self.forwarded_log.read_text().splitlines()]

    def close(self) -> int:
        try:
            self.proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        try:
            return self.proc.wait(timeout=30)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()


@pytest.fixture
def gateway(tmp_path):
    gw = Gateway(tmp_path)
    gw.send(call("warm", "up"))
    assert gw.wait_for(lambda: gw.by_id("warm")), "the gateway did not come up"
    yield gw
    gw.close()


def test_unterminated_oversized_frame_hits_the_drain_deadline_but_the_call_in_hand_finishes(gateway):
    """F-2: one -32700 without id, reading stops, the in-flight call is still answered, exit status 2."""
    gateway.send(call(1, "in-flight", delay=2000))
    assert gateway.wait_for(lambda: any(m.get("method") == "tools/call" and m["params"]["arguments"]["text"] == "in-flight" for m in gateway.forwarded()))
    gateway.send(b"x" * (1024 * 1024 + 10))  # over the limit, and no LF ever follows
    started = time.monotonic()
    assert gateway.wait_for(lambda: gateway.by_id(1), timeout=10), "the call in hand must still be answered"
    assert gateway.by_id(1)[0]["result"]["content"][0]["text"] == "in-flight"
    assert gateway.wait_for(lambda: any(m.get("error", {}).get("code") == -32700 and "id" not in m for _, m in gateway.lines), timeout=15)
    assert gateway.proc.wait(timeout=20) == 2
    assert time.monotonic() - started < 15, "the 5 s drain deadline is total, not idle"


def test_drain_ceiling_stops_the_gateway(gateway):
    try:
        gateway.send(b"y" * (66 * 1024 * 1024))
    except (BrokenPipeError, OSError):
        pass  # expected: past the ceiling the gateway stops reading and closes the connection
    assert gateway.wait_for(lambda: any(m.get("error", {}).get("code") == -32700 for _, m in gateway.lines), timeout=30)
    assert gateway.proc.wait(timeout=30) == 2


def test_oversized_but_terminated_frame_is_rejected_and_service_continues(gateway):
    gateway.send(b'{"pad":"' + b"z" * (1024 * 1024 + 100) + b'"}\n')
    gateway.send(call(2, "after"))
    assert gateway.wait_for(lambda: gateway.by_id(2), timeout=15)
    assert gateway.by_id(2)[0]["result"]["content"][0]["text"] == "after"
    assert any(m.get("error", {}).get("code") == -32700 and "id" not in m for _, m in gateway.lines)


def test_queue_is_bounded_and_overflow_is_refused(gateway):
    gateway.send(call("slow", "slow", delay=1500))
    burst = b"".join(call(f"q{i}", f"q{i}") for i in range(40))
    gateway.send(burst)
    assert gateway.wait_for(lambda: all(gateway.by_id(f"q{i}") for i in range(40)), timeout=30)
    refused = [i for i in range(40) if gateway.by_id(f"q{i}")[0].get("error", {}).get("code") == -32603]
    served = [i for i in range(40) if "result" in gateway.by_id(f"q{i}")[0]]
    assert refused and served, (refused, served)
    assert len(served) <= 32, "at most 32 requests wait in the queue"
    texts = [m["params"]["arguments"]["text"] for m in gateway.forwarded() if m.get("method") == "tools/call"]
    assert not any(f"q{i}" in texts for i in refused), "a refused request is never forwarded"


def test_reusing_an_in_flight_id_is_rejected_and_the_original_keeps_it(gateway):
    gateway.send(call(7, "first", delay=1000))
    gateway.send(call(7, "second"))
    assert gateway.wait_for(lambda: len(gateway.by_id(7)) == 2, timeout=15)
    replies = gateway.by_id(7)
    assert replies[0]["error"]["code"] == -32600
    assert replies[1]["result"]["content"][0]["text"] == "first"
    assert "second" not in [m["params"]["arguments"]["text"] for m in gateway.forwarded() if m.get("method") == "tools/call"]


def test_cancelling_a_queued_request_removes_it_unforwarded_and_unanswered(gateway):
    gateway.send(call("busy", "busy", delay=1500))
    gateway.send(call(8, "queued"))
    gateway.send(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 8}}).encode() + b"\n")
    gateway.send(call(9, "next"))
    assert gateway.wait_for(lambda: gateway.by_id(9), timeout=15)
    assert gateway.by_id(8) == [], "no response is written for a cancelled request"
    assert "queued" not in [m["params"]["arguments"]["text"] for m in gateway.forwarded() if m.get("method") == "tools/call"]


@pytest.mark.parametrize("request_id", ["8", 8.0, None, True, 999])
def test_a_cancellation_that_does_not_match_exactly_is_inert(gateway, request_id):
    gateway.send(call(8, "keep", delay=800))
    gateway.send(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request_id}}).encode() + b"\n")
    assert gateway.wait_for(lambda: gateway.by_id(8), timeout=15)
    assert gateway.by_id(8)[0]["result"]["content"][0]["text"] == "keep"
    assert not [m for m in gateway.forwarded() if m.get("method") == "notifications/cancelled"]


def test_cancelling_a_running_call_reaches_the_upstream_once_with_only_the_request_id(gateway):
    gateway.send(call(10, "running", delay=2000))
    assert gateway.wait_for(lambda: any(m.get("method") == "tools/call" and m["params"]["arguments"]["text"] == "running" for m in gateway.forwarded()))
    cancel = json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 10}}).encode() + b"\n"
    gateway.send(cancel + cancel)
    gateway.send(call(11, "after"))
    assert gateway.wait_for(lambda: gateway.by_id(11), timeout=15)
    upstream_id = next(m["id"] for m in gateway.forwarded() if m.get("method") == "tools/call" and m["params"]["arguments"]["text"] == "running")
    cancels = [m for m in gateway.forwarded() if m.get("method") == "notifications/cancelled"]
    assert cancels == [{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": upstream_id}}]
    time.sleep(2.2)
    assert gateway.by_id(10) == [], "the late upstream answer for a cancelled call is never relayed"
