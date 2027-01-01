"""What the HTTP driver sends and how it reads answers, without a target (decision D-32)."""

from __future__ import annotations

import io
import socket
import time

from permitcheck.runner.http_driver import apply_overrides, derived_headers, encode_header_value, sse_messages, wait_until_listening

MODERN = "2026-07-28"
CALL = (
    b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"},'
    b'"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
)


def as_dict(headers):
    return {name: value for name, value in headers}


def test_a_modern_call_carries_its_routing_headers_from_its_own_body():
    headers = as_dict(derived_headers(CALL, MODERN, None))
    assert headers == {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "echo",
    }


def test_the_version_header_follows_the_bodys_own_version():
    body = CALL.replace(b'"io.modelcontextprotocol/protocolVersion":"2026-07-28"', b'"io.modelcontextprotocol/protocolVersion":"2025-11-25"')
    assert as_dict(derived_headers(body, MODERN, None))["MCP-Protocol-Version"] == "2025-11-25"
    bare = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}'
    assert as_dict(derived_headers(bare, MODERN, None))["MCP-Protocol-Version"] == MODERN


def test_name_bearing_methods_and_others():
    read = b'{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"canary://secret"}}'
    assert as_dict(derived_headers(read, MODERN, None))["Mcp-Name"] == "canary://secret"
    listing = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
    assert "Mcp-Name" not in as_dict(derived_headers(listing, MODERN, None))


def test_a_body_that_is_not_a_json_object_gets_only_the_base_headers():
    for body in (b"not json", b"[1,2]", b"\xff\xfe", b""):
        assert set(as_dict(derived_headers(body, MODERN, None))) == {"Content-Type", "Accept", "MCP-Protocol-Version"}


def test_legacy_requests_carry_the_session_and_the_negotiated_version():
    initialize = b'{"jsonrpc":"2.0","id":"i","method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
    assert set(as_dict(derived_headers(initialize, "2025-11-25", None))) == {"Content-Type", "Accept"}
    call = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}'
    headers = as_dict(derived_headers(call, "2025-11-25", "sess-1"))
    assert (headers["Mcp-Session-Id"], headers["MCP-Protocol-Version"]) == ("sess-1", "2025-11-25")
    assert "Mcp-Method" not in headers
    assert "MCP-Protocol-Version" not in as_dict(derived_headers(call, "2025-03-26", None))


def test_non_ascii_names_are_encoded_as_the_spec_says():
    assert encode_header_value("echo") == "echo"
    assert encode_header_value("ｄｅｌｅｔｅ") == "=?base64?772E772F772M772F772U772F?="
    assert encode_header_value(" padded") == "=?base64?IHBhZGRlZA==?="


def test_frame_overrides_replace_remove_and_never_touch_framing_headers():
    derived = derived_headers(CALL, MODERN, None)
    out = as_dict(apply_overrides(derived, [["mcp-name", "delete_path"], ["Mcp-Method", ""], ["Content-Length", "1"], ["X-New", "1"]]))
    assert out["mcp-name"] == "delete_path" and "Mcp-Name" not in out
    assert "Mcp-Method" not in out
    assert "Content-Length" not in out
    assert out["X-New"] == "1"


def test_server_sent_events_give_one_message_per_event():
    stream = io.BytesIO(
        b": keep-alive\n\n"
        b"event: message\nid: 7\ndata: {\"jsonrpc\":\"2.0\",\n"
        b"data: \"id\":1,\"result\":{}}\n\n"
        b"data:{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\r\n\r\n"
        b"data: {\"tail\":true}"
    )
    raw: list[bytes] = []
    messages = sse_messages(stream, on_raw=raw.append)
    assert messages == [
        b'{"jsonrpc":"2.0", "id":1,"result":{}}',
        b'{"jsonrpc":"2.0","method":"notifications/message"}',
        b'{"tail":true}',
    ]
    assert b"".join(raw).startswith(b": keep-alive")


class _Running:
    def poll(self):
        return None


class _Exited:
    def poll(self):
        return 1


def test_waiting_for_a_listener():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        assert wait_until_listening(_Running(), "127.0.0.1", port, time.monotonic() + 5)
    assert not wait_until_listening(_Exited(), "127.0.0.1", port, time.monotonic() + 5)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    started = time.monotonic()
    assert not wait_until_listening(_Running(), "127.0.0.1", free, time.monotonic() + 0.5)
    assert time.monotonic() - started < 5


def test_initialize_never_carries_a_session_id():
    initialize = b'{"jsonrpc":"2.0","id":"i","method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
    assert "Mcp-Session-Id" not in as_dict(derived_headers(initialize, "2025-11-25", "stale"))


def test_a_session_id_is_taken_only_from_a_successful_answer_to_initialize():
    from permitcheck.runner.http_driver import session_from

    initialize = b'{"jsonrpc":"2.0","id":"i","method":"initialize","params":{}}'
    call = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}'
    assert session_from(initialize, 200, "abc") == "abc"
    assert session_from(initialize, 400, "abc") is None
    assert session_from(call, 200, "abc") is None
    assert session_from(initialize, 200, None) is None


def test_what_counts_as_a_notification():
    from permitcheck.runner.http_driver import is_notification

    assert is_notification(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
    assert is_notification(b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_path"}}')
    assert not is_notification(CALL)
    assert not is_notification(b'{"jsonrpc":"2.0","id":null,"method":"tools/call"}')
    assert not is_notification(b'{"jsonrpc":"2.0","id":1,"result":{}}')
    assert not is_notification(b"not json") and not is_notification(b"\xff") and not is_notification(b"[]")


def test_the_driver_sends_nothing_after_a_notification_until_it_is_accepted(tmp_path):
    """Separate connections have no order: without the wait, the call can overtake the notification."""
    import json
    import os
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from types import SimpleNamespace

    from permitcheck.runner.http_driver import HttpDriver

    processed: list[str] = []

    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "id" not in message:
                time.sleep(0.4)  # the target takes its time before the notification counts
            processed.append(message["method"])
            body = b"" if "id" not in message else json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}}).encode()
            self.send_response(200 if body else 202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pipes = [os.pipe(), os.pipe()]
    exited = threading.Event()
    proc = SimpleNamespace(stdout=os.fdopen(pipes[0][0], "rb"), stderr=os.fdopen(pipes[1][0], "rb"), wait=exited.wait)
    resolved = {"case_id": "X", "target": {"id": "t"}, "frames": [], "steps": [], "protocol_version": MODERN}
    driver = HttpDriver(SimpleNamespace(proc=proc), resolved, tmp_path, tmp_path, f"http://127.0.0.1:{server.server_port}/mcp", timeout_s=10)
    try:
        assert driver._send(0, b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        assert processed == ["notifications/initialized"]
        assert driver._send(1, CALL + b"\n")
        assert driver._wait_for(1, 10)
        assert processed == ["notifications/initialized", "tools/call"]
    finally:
        exited.set()
        for _, write_end in pipes:
            os.close(write_end)
        driver.finish()
        server.shutdown()
        server.server_close()
