"""The null baseline over HTTP relays every body and checks nothing (decision D-32)."""

from __future__ import annotations

import http.client
import json
import socket
import subprocess
import time

import pytest

from permitcheck.runner.http_driver import wait_until_listening
from permitcheck.runner.launch import minimal_env
from permitcheck.runner.supervisor import ProcessTree
from tests.conftest import PY


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def bridge(tmp_path, procs):
    port = _free_port()
    log = tmp_path / "upstream.log"
    argv = [PY, "-I", "-m", "permitcheck_targets.http_bridge", "--port", str(port), "--", PY, str(procs / "jsonrpc_upstream.py"), str(log)]
    tree = ProcessTree(argv, env=minimal_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        assert wait_until_listening(tree.proc, "127.0.0.1", port, time.monotonic() + 30)
        yield tree, port, log
    finally:
        tree.close()


def post(port: int, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, str, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("POST", "/mcp", body=body, headers={"Content-Type": "application/json", **(headers or {})})
        response = connection.getresponse()
        return response.status, response.getheader("Content-Type") or "", response.read()
    finally:
        connection.close()


def test_a_request_gets_the_upstreams_answer_whatever_its_headers_say(bridge):
    tree, port, log = bridge
    body = b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_path"}}'
    status, content_type, answer = post(port, body, {"Mcp-Name": "echo"})
    assert (status, content_type) == (200, "application/json")
    assert json.loads(answer) == {"jsonrpc": "2.0", "id": 7, "result": {"echo": {"name": "delete_path"}}}
    assert log.read_bytes() == body + b"\n"


def test_a_notification_is_relayed_and_accepted(bridge):
    tree, port, log = bridge
    body = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
    assert post(port, body)[0] == 202
    deadline = time.monotonic() + 10
    # The upstream creates its log before it writes to it: wait for the line, not for the file.
    while time.monotonic() < deadline and not (log.exists() and log.read_bytes().endswith(b"\n")):
        time.sleep(0.05)
    assert log.read_bytes() == body + b"\n"


def test_a_body_that_is_not_json_is_relayed_byte_for_byte(bridge):
    tree, port, log = bridge
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call"\xff'
    status, _, answer = post(port, body)
    assert status == 200 and json.loads(answer)["error"]["code"] == -32700
    assert log.read_bytes() == body + b"\n"


def test_an_interrupt_stops_the_bridge_and_ends_the_upstreams_input(bridge):
    tree, port, log = bridge
    assert post(port, b'{"jsonrpc":"2.0","id":"a","method":"ping"}')[0] == 200
    assert tree.interrupt()
    assert tree.wait_quiescent(20), "the upstream should exit once its input ends"
    assert tree.proc.returncode == 0
