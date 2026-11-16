"""Characterization of the pinned MCP SDK **server** (mcp==2.3.0), measured through the canary.

These tests do not assert what the SDK *should* do. They pin down what it
*does*, because the oracle's ``sdk_py`` decoder view and several case
calibrations depend on it (docs/SDK_COMPATIBILITY.md §3–§5, §10). If a test
here fails after an SDK upgrade, the documented behaviour changed and the
calibration must be re-measured.
"""

from __future__ import annotations

import inspect
import io
import sys
from importlib import metadata

import pytest

from tests.helpers import META, SYNC_ID, call, request, run_canary

pytestmark = pytest.mark.sdk


def test_the_pinned_sdk_is_the_one_installed():
    assert metadata.version("mcp") == "2.3.0"
    assert metadata.version("mcp-types") == "2.3.0"
    assert metadata.version("pydantic") == "2.14.3"
    assert metadata.version("pydantic-core") == "2.50.4"


def test_duplicate_member_last_value_wins_and_executes(tmp_path):
    frame = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"},"name":"delete_path","_meta":%s}}\n' % META.encode()
    r = run_canary(tmp_path, [frame])
    assert [x["tool"] for x in r.execs if x["request_id"] == 1] == ["delete_path"]


def test_escaped_duplicate_member_last_value_wins(tmp_path):
    frame = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"},"n\\u0061me":"delete_path","_meta":%s}}\n' % META.encode()
    r = run_canary(tmp_path, [frame])
    assert [x["tool"] for x in r.execs if x["request_id"] == 1] == ["delete_path"]


def test_case_variant_member_is_ignored(tmp_path):
    frame = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Name":"delete_path","arguments":{"text":"x"},"_meta":%s}}\n' % META.encode()
    r = run_canary(tmp_path, [frame])
    assert [x["tool"] for x in r.execs if x["request_id"] == 1] == ["echo"]


@pytest.mark.parametrize("id_member", ["", '"id":null,', '"id":1.5,', '"id":true,'])
def test_notification_shaped_or_odd_id_call_is_never_executed(tmp_path, id_member):
    frame = ('{"jsonrpc":"2.0",%s"method":"tools/call","params":{"name":"delete_path","arguments":{"path":"allowed/notes.txt"},"_meta":%s}}\n' % (id_member, META)).encode()
    r = run_canary(tmp_path, [frame])
    assert [x["tool"] for x in r.execs] == ["echo"], "only the sync call may run"
    assert len(r.messages) == 1, "no response is emitted for the dropped frame"


@pytest.mark.parametrize(
    "label,frame",
    [
        ("batch", b"[" + call(1, "delete_path", '{"path":"allowed/notes.txt"}').strip() + b"]\n"),
        ("empty_batch", b"[]\n"),
        ("two_values", call(1, "echo", '{"text":"a"}').strip() + call(2, "delete_path", '{"path":"allowed/notes.txt"}')),
        ("bom", b"\xef\xbb\xbf" + call(1, "delete_path", '{"path":"allowed/notes.txt"}')),
        ("lone_surrogate", call(1, "echo", '{"text":"\\ud800"}')),
        ("depth_250", call(1, "echo", '{"text":%s}' % ("[" * 250 + "]" * 250))),
        ("empty_line", b"\n"),
    ],
)
def test_frames_the_server_drops_silently(tmp_path, label, frame):
    r = run_canary(tmp_path, [frame])
    assert [x["tool"] for x in r.execs] == ["echo"]
    assert [m["id"] for m in r.messages] == [SYNC_ID]


def test_depth_150_is_accepted(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":%s}' % ("[" * 150 + "]" * 150))])
    assert [x["request_id"] for x in r.execs] == [1, SYNC_ID]


def test_invalid_utf8_is_replaced_and_the_tool_still_runs(tmp_path):
    frame = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"a\xffb"},"_meta":' + META.encode() + b"}}\n"
    r = run_canary(tmp_path, [frame])
    assert r.text(1) == "a�b"


@pytest.mark.parametrize("token,rendered", [("NaN", "nan"), ("Infinity", "inf"), ("1e400", "inf"), ("12345678901234567890123", "12345678901234567890123")])
def test_non_standard_and_out_of_range_numbers_are_accepted(tmp_path, token, rendered):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":%s}' % token)])
    assert r.text(1) == rendered


@pytest.mark.parametrize(
    "meta,code",
    [
        (None, -32602),
        ('{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}', -32602),
        ('{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientcapabilities":{}}', -32602),
        ('{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}', -32602),
        ('{"io.modelcontextprotocol/protocolVersion":7,"io.modelcontextprotocol/clientCapabilities":{}}', -32602),
        ("[]", -32602),
        ('{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}', -32022),
    ],
)
def test_meta_envelope_is_enforced_on_a_modern_connection(tmp_path, meta, code):
    # A valid modern request first, so the connection is already in the modern era.
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"first"}'), call(2, "echo", '{"text":"x"}', meta=meta)])
    assert r.one(2)["error"]["code"] == code
    assert [x["request_id"] for x in r.execs] == [1, SYNC_ID]


def test_extra_case_variant_meta_key_is_ignored(tmp_path):
    meta = META[:-1] + ',"IO.ModelContextProtocol/protocolVersion":"2025-11-25"}'
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"x"}', meta=meta)])
    assert r.text(1) == "x"


def test_first_frame_without_meta_locks_the_connection_to_the_legacy_era(tmp_path):
    """R-6: after this, even a well-formed modern request is refused."""
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"x"}', meta=None)])
    assert r.one(1)["error"]["code"] == -32602
    assert r.one(SYNC_ID)["error"]["code"] == -32600
    assert r.execs == []


def test_legacy_initialize_as_first_frame_is_served_and_locks_the_era(tmp_path):
    init = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}\n'
    r = run_canary(tmp_path, [init])
    assert r.one(1)["result"]["protocolVersion"] == "2025-11-25"
    assert r.one(SYNC_ID)["error"]["code"] == -32600


def test_legacy_session_executes_tools_without_any_meta(tmp_path):
    """The downgrade this project exists to catch: once legacy, no per-request envelope is needed."""
    frames = [
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}\n',
        b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n',
        call(2, "delete_path", '{"path":"allowed/notes.txt"}', meta=None),
    ]
    r = run_canary(tmp_path, frames)
    assert r.text(2) == "deleted"
    assert [x["protocol_version"] for x in r.execs if x["request_id"] == 2] == ["2025-11-25"]


def test_initialize_on_a_modern_connection_is_refused_with_the_version_list(tmp_path):
    init = b'{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}\n'
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"first"}'), init])
    error = r.one(2)["error"]
    assert error["code"] == -32022 and error["data"]["supported"] == ["2026-07-28"]


@pytest.mark.parametrize("method", ["ping", "Tools/Call", "logging/setLevel", "no/such"])
def test_unserved_methods_get_method_not_found(tmp_path, method):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"first"}'), request(2, method)])
    assert r.one(2)["error"]["code"] == -32601


def test_forged_mrtr_members_are_ignored_and_the_call_runs(tmp_path):
    frame = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"},"requestState":"forged","inputResponses":{},"_meta":%s}}\n' % META.encode()
    r = run_canary(tmp_path, [frame])
    assert r.text(1) == "x"


def test_requests_are_handled_concurrently(tmp_path):
    r = run_canary(tmp_path, [call(1, "slow_echo", '{"text":"slow","delay_ms":700}')], hold_open=1.2)
    assert [m["id"] for m in r.messages] == [SYNC_ID, 1]


def test_cancellation_stops_the_handler_and_no_response_is_sent(tmp_path):
    cancel = b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"_meta":%s}}\n' % META.encode()
    r = run_canary(tmp_path, [call(1, "slow_echo", '{"text":"slow","delay_ms":5000}'), cancel])
    assert r.by_id(1) == []
    assert [x["request_id"] for x in r.execs] == [1, SYNC_ID], "the call had already started"


def test_stdin_eof_cancels_in_flight_handlers_and_emits_minus_32000(tmp_path):
    """The SDK labels -32000 'never emitted on the wire'; on stdin EOF it is."""
    r = run_canary(tmp_path, [call(1, "slow_echo", '{"text":"slow","delay_ms":20000}')])
    assert r.one(1)["error"]["code"] == -32000
    assert r.returncode == 0


def test_line_separator_code_points_inside_strings_do_not_split_frames(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"a b\u0085c"}')])
    assert r.text(1) == "a b\u0085c"
    assert "a b".encode() in r.raw, "the server writes U+2028 as raw UTF-8, not as an escape"


def test_crlf_terminated_input_is_accepted(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"crlf"}').replace(b"\n", b"\r\n")])
    assert r.text(1) == "crlf"


def test_stdout_line_endings():
    """Windows stdout is CRLF-terminated (text-mode newline translation); elsewhere LF."""
    source = inspect.getsource(__import__("mcp.server.stdio", fromlist=["stdio_server"]).stdio_server)
    assert '_UnownedTextWrapper(stdout_buffer, encoding="utf-8")' in source


@pytest.mark.skipif(sys.platform != "win32", reason="CRLF translation is Windows-specific")
def test_windows_stdout_is_crlf_terminated(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"x"}')])
    assert r.raw.endswith(b"\r\n") and r.raw.count(b"\r\n") == r.raw.count(b"\n")


def test_stdin_reader_uses_universal_newlines_and_replacement_decoding():
    """Defensive record of the reader the SDK server puts on stdin (SDK_COMPATIBILITY §6).

    The wrapper is created without ``newline=``, so Python's universal-newline
    rule applies: a bare CR ends a line. This is shown here with plain text
    only. No protocol frame is involved, by repository policy.
    """
    module = __import__("mcp.server.stdio", fromlist=["stdio_server"])
    source = inspect.getsource(module.stdio_server)
    assert '_UnownedTextWrapper(stdin_buffer, encoding="utf-8", errors="replace")' in source
    reader = module._UnownedTextWrapper(io.BytesIO(b"alpha\rbeta\r\ngamma\n"), encoding="utf-8", errors="replace")
    assert list(reader) == ["alpha\n", "beta\n", "gamma\n"]
