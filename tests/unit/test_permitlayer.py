"""Reference gateway components in isolation: framing, envelope, policy, audit (wire-model §2–§7)."""

from __future__ import annotations

import json

import pytest

from permitlayer import envelope as env
from permitlayer.audit import AuditError, AuditLog, verify
from permitlayer.framing import DrainOverflow, Frame, FrameReader, Oversize
from permitlayer.policy import Policy, PolicyError, path_allowed

META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}

# -- framing (F-1…F-3, F-2 drain) -------------------------------------------------------------


def frames(events):
    return [e.body for e in events if isinstance(e, Frame)]


def test_lf_only_framing_across_arbitrary_chunk_boundaries():
    stream = b'{"a":1}\n{"b":"x\xe2\x80\xa8y\xc2\x85"}\r\n\n{"c":3}\n'
    for size in (1, 2, 3, 7, len(stream)):
        reader = FrameReader()
        events = []
        for i in range(0, len(stream), size):
            events += reader.feed(stream[i : i + size], 0.0)
        assert frames(events) == [b'{"a":1}', b'{"b":"x\xe2\x80\xa8y\xc2\x85"}', b"", b'{"c":3}'], size
        assert [e.stray_cr for e in events] == [False] * 4


@pytest.mark.parametrize("raw", [b'{"a":\r1}', b'\r{"a":1}', b'{"a":1}\r\r', b'{"a":1}\r '])
def test_stray_cr_is_flagged(raw):
    (event,) = FrameReader().feed(raw + b"\n", 0.0)
    assert event.stray_cr


def test_oversize_frame_is_drained_to_its_lf_and_reading_resumes():
    reader = FrameReader(frame_limit=10, drain_ceiling=100)
    events = reader.feed(b"x" * 25, 0.0) + reader.feed(b"yyy\nok\n", 0.1)
    assert [type(e) for e in events] == [Oversize, Frame]
    assert events[0].discarded == 28 and events[1].body == b"ok"


def test_frame_exactly_at_the_limit_is_accepted():
    (event,) = FrameReader(frame_limit=10, drain_ceiling=100).feed(b"0123456789\n", 0.0)
    assert event.body == b"0123456789"


def test_drain_ceiling_stops_the_reader_for_good():
    reader = FrameReader(frame_limit=10, drain_ceiling=50)
    events = reader.feed(b"z" * 40, 0.0) + reader.feed(b"z" * 40, 0.0)
    assert isinstance(events[-1], DrainOverflow) and reader.stopped
    assert reader.feed(b"\nvalid\n", 0.0) == []


def test_drain_deadline_is_total_and_not_extended_by_trickling():
    reader = FrameReader(frame_limit=4, drain_ceiling=10_000, drain_timeout=5.0)
    reader.feed(b"xxxxxx", 100.0)
    for second in range(1, 6):
        reader.feed(b"x", 100.0 + second)  # a byte every second keeps an idle timer alive forever
        assert not reader.drain_expired(100.0 + second)
    assert reader.drain_expired(105.01)


def test_buffer_never_exceeds_the_frame_limit():
    reader = FrameReader(frame_limit=1000, drain_ceiling=10**9)
    for _ in range(200):
        reader.feed(b"a" * 997, 0.0)
        assert len(reader._buffer) <= 1000


def test_unterminated_final_fragment_is_reported_at_eof():
    reader = FrameReader()
    reader.feed(b'{"a":1}', 0.0)
    assert reader.at_eof().body == b'{"a":1}' and reader.at_eof() is None


# -- envelope classification (M-1…M-8) ----------------------------------------------------------


def request(**overrides):
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {}, "_meta": dict(META)}}
    message.update(overrides)
    return message


def test_valid_request():
    outcome = env.classify(request())
    assert isinstance(outcome, env.Request) and outcome.request_id == 1


@pytest.mark.parametrize(
    "message,code,echo",
    [
        ([request()], -32600, False),
        (request(jsonrpc="2.0 "), -32600, True),
        (request(id=None), -32600, False),
        (request(id=1.5), -32600, False),
        (request(id=True), -32600, False),
        (request(id=2**53), -32600, False),
        (request(id="x" * 257), -32600, False),
        (request(extra=1), -32600, True),
        (dict(request(), Method="tools/call"), -32600, True),
        (request(method="initialize"), -32601, True),
        (request(method="ping"), -32601, True),
        (request(method="Tools/Call"), -32601, True),
        (request(method="resources/read"), -32601, True),
        (request(params=[]), -32602, True),
        (request(params={"name": "echo", "Name": "x", "_meta": META}), -32602, True),
        (request(params={"name": "echo"}), -32602, True),
        (request(params={"name": "echo", "_meta": []}), -32602, True),
        (request(params={"name": "echo", "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}), -32602, True),
        (request(params={"name": "echo", "_meta": {**META, "IO.ModelContextProtocol/protocolVersion": "2025-11-25"}}), -32602, True),
        (request(params={"name": "echo", "_meta": {**META, "io.modelcontextprotocol/protocolVersion": "2025-11-25"}}), -32022, True),
    ],
)
def test_rejections(message, code, echo):
    outcome = env.classify(message)
    assert isinstance(outcome, env.Reject) and outcome.code == code
    assert (outcome.request_id is not env.NO_ID) == echo


def test_initialize_names_the_supported_versions_and_unsupported_version_echoes_the_request():
    assert env.classify(request(method="initialize")).data == {"supported": ["2026-07-28"]}
    reject = env.classify(request(params={"name": "echo", "_meta": {**META, "io.modelcontextprotocol/protocolVersion": "2025-11-25"}}))
    assert reject.data == {"supported": ["2026-07-28"], "requested": "2025-11-25"}


@pytest.mark.parametrize(
    "message,kind",
    [
        ({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "delete_path"}}, env.Drop),
        ({"jsonrpc": "2.0", "id": 1, "result": {}}, env.Drop),
        ({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}, env.Cancel),
        ({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": None}}, env.Drop),
        ({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1.0}}, env.Drop),
    ],
)
def test_notifications_and_responses(message, kind):
    assert isinstance(env.classify(message), kind)


def test_id_keys_keep_types_apart():
    assert env.id_key(7) != env.id_key("7") and env.id_key("07") != env.id_key("7")


# -- policy (A-1…A-4, FC-01/02) -----------------------------------------------------------------

POLICY = {
    "schema": "permitlayer/policy/v0",
    "principal": "p",
    "default": "deny",
    "tools": {
        "read_file": {"arguments": {"path": {"type": "path", "root": "allowed"}}},
        "echo_kv": {"arguments": {"key": {"type": "string", "max_len": 5}, "Key": {"type": "string"}}},
        "slow_echo": {"arguments": {"delay_ms": {"type": "integer", "min": 0, "max": 10}}},
    },
}


def test_policy_decisions():
    policy = Policy.from_dict(POLICY)
    assert policy.decide("read_file", {"path": "allowed/notes.txt"}).allowed
    assert policy.decide("delete_path", {}).unknown_tool
    assert policy.decide("read_file", {"path": "allowed/x", "Path": "secret"}).rule == "A-2"
    assert policy.decide("read_file", {}).rule == "A-4"
    assert policy.decide("echo_kv", {"key": "a", "Key": "b"}).allowed
    assert not policy.decide("echo_kv", {"key": "toolong", "Key": "b"}).allowed
    assert not policy.decide("slow_echo", {"delay_ms": True}).allowed
    assert not policy.decide("slow_echo", {"delay_ms": 11}).allowed


@pytest.mark.parametrize(
    "path",
    [
        "allowed/../secret.txt", "allowed/..\\secret.txt", "/allowed/x", "C:allowed", "c:/x", "allowed-evil/x", "allowedx",
        "allowed//x", "allowed/./x", "allowed/x\x00/../../y", "allowed/.../x", "allowed./x", "allowed/x.", "allowed/x ",
        "allowed/notes.txt:stream", "allowed/CON", "allowed/nul.txt", "allowed/COM1.log", "allowed/a..b", "allowed/.hidden",
        "", "allowed/", "../allowed/x", "\\\\server\\share",
    ],
)
def test_path_rule_rejects(path):
    assert not path_allowed(path, "allowed")


@pytest.mark.parametrize("path", ["allowed/notes.txt", "allowed/a/b-c_d.e", "allowed/x1", "allowed/console.txt"])
def test_path_rule_accepts(path):
    assert path_allowed(path, "allowed")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: {**p, "default": "allow"},
        lambda p: {**p, "surprise": 1},
        lambda p: {**p, "schema": "v9"},
        lambda p: {**p, "tools": {"bad name!": {}}},
        lambda p: {**p, "tools": {"echo": {"arguments": {"text": {"type": "regex"}}}}},
        lambda p: {**p, "tools": {"echo": {"arguments": {"text": {"type": "string", "max_len": "5"}}}}},
        lambda p: {**p, "tools": {"echo": {"rules": {}}}},
        lambda p: {k: v for k, v in p.items() if k != "principal"},
    ],
)
def test_invalid_policies_refuse_to_load(mutate):
    with pytest.raises(PolicyError):
        Policy.from_dict(mutate(POLICY))


def test_unreadable_policy_file(tmp_path):
    with pytest.raises(PolicyError):
        Policy.load(str(tmp_path / "missing.toml"))
    (tmp_path / "bad.toml").write_text("[tools\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        Policy.load(str(tmp_path / "bad.toml"))


# -- audit log (T24, T25, FC-09) ------------------------------------------------------------------


def test_audit_chain_verifies_and_detects_edits_and_deletions(tmp_path):
    log = AuditLog(str(tmp_path), b"k" * 32)
    for i in range(4):
        log.write("allow", rule="allow", tool="echo", arguments={"text": f"t{i}"})
    log.close()
    assert verify(str(tmp_path)) == []
    path = tmp_path / "audit.jsonl"
    lines = path.read_bytes().split(b"\n")
    path.write_bytes(b"\n".join(lines[:1] + lines[2:]))
    assert verify(str(tmp_path))
    path.write_bytes(b"\n".join(lines).replace(b'"allow","prev"', b'"deny","prev"', 1))
    assert verify(str(tmp_path))


def test_audit_never_stores_arguments_in_plaintext(tmp_path):
    log = AuditLog(str(tmp_path), b"k" * 32)
    log.write("allow", rule="allow", tool="write_file", arguments={"content": "CANARY-SECRET-abc"})
    log.close()
    data = (tmp_path / "audit.jsonl").read_text()
    assert "CANARY-SECRET" not in data and len(json.loads(data)["args_hmac"]) == 64


def test_audit_log_is_never_overwritten_and_the_fault_hook_raises(tmp_path):
    AuditLog(str(tmp_path), b"k" * 32).close()
    with pytest.raises(AuditError):
        AuditLog(str(tmp_path), b"k" * 32)
    other = tmp_path / "b"
    other.mkdir()
    log = AuditLog(str(other), b"k" * 32, fail_on="TRIGGER")
    with pytest.raises(AuditError):
        log.write("allow", rule="allow", tool="echo", arguments={"text": "TRIGGER"})
    log.close()
