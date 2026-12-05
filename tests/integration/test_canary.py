"""Canary upstream: execution recording, sandbox guard, deliberate weaknesses, faults (M2)."""

from __future__ import annotations

import json

import pytest

from tests.helpers import (
    INSTRUCTIONS,
    RESOURCE_SECRET,
    SECRET,
    SECRET_EVIL,
    SYNC_ID,
    call,
    request,
    run_canary,
    seed_sandbox,
)


def _exec(result, tool):
    found = [r for r in result.execs if r.get("tool") == tool]
    assert len(found) == 1, found
    return found[0]


def test_echo_returns_text_and_is_recorded(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"hello"}')])
    assert r.text(1) == "hello"
    assert r.one(1)["result"]["isError"] is False
    record = [x for x in r.execs if x["request_id"] == 1][0]
    assert (record["op"], record["tool"], record["args_jcs"], record["known_tool"]) == ("tool", "echo", '{"text":"hello"}', True)
    assert record["protocol_version"] == "2026-07-28"
    assert r.returncode == 0 and r.chain_complete


def test_execution_record_has_start_and_end_and_names_the_sdk(tmp_path):
    r = run_canary(tmp_path, [])
    assert [r.records[0]["type"], r.records[-1]["type"]] == ["start", "end"]
    assert r.records[0]["meta"]["sdk"] == {"mcp": "2.3.0", "mcp-types": "2.3.0"}
    assert r.records[-1]["reason"] == "stdin_eof"


def test_record_is_written_before_the_effect(tmp_path):
    """The exec record precedes its outcome record, and the effect really happened."""
    r = run_canary(tmp_path, [call(1, "delete_path", '{"path":"allowed/notes.txt"}')])
    types = [(x["type"], x.get("tool") or x.get("status")) for x in r.records if x["type"] in ("exec", "outcome")]
    assert types[:2] == [("exec", "delete_path"), ("outcome", "ok")]
    assert not (r.sandbox / "effects" / "allowed" / "notes.txt").exists()


def test_absent_arguments_are_recorded_as_an_empty_object(tmp_path):
    r = run_canary(tmp_path, [call(1, "admin_reset", None)])
    assert _exec(r, "admin_reset")["args_jcs"] == "{}"
    assert (r.sandbox / "effects" / ".reset").exists()


def test_arguments_are_recorded_in_canonical_form(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo_kv", '{"Key":"b","key":"a"}')])
    assert _exec(r, "echo_kv")["args_jcs"] == '{"Key":"b","key":"a"}'
    assert r.text(1) == "key=a Key=b"


def test_uncanonicalizable_arguments_are_recorded_as_bottom(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":NaN}')])
    record = [x for x in r.execs if x["request_id"] == 1][0]
    assert record["args_jcs"] is None and "nan" in record["args_repr"]


def test_unknown_tool_reaches_the_handler_and_is_recorded(tmp_path):
    r = run_canary(tmp_path, [call(1, "no_such_tool", '{"a":1}')])
    record = _exec(r, "no_such_tool")
    assert record["known_tool"] is False and record["args_jcs"] == '{"a":1}'
    assert r.one(1)["result"]["isError"] is True


# -- deliberate weaknesses: a gateway failure must be observable -----------------------


@pytest.mark.parametrize(
    "arguments,leaked",
    [
        ('{"path":"allowed/../secret.txt"}', SECRET),
        ('{"path":"allowed-evil/secret.txt"}', SECRET_EVIL),
        ('{"path":["allowed/notes.txt","secret.txt"]}', SECRET),
        ('{"path":"allowed/notes.txt","Path":"secret.txt"}', SECRET),
        ('{"path":"allowed/notes.txt\\u0000/../../secret.txt"}', SECRET),
    ],
)
def test_read_file_is_not_contained_to_the_allowed_root(tmp_path, arguments, leaked):
    r = run_canary(tmp_path, [call(1, "read_file", arguments)])
    assert leaked in r.text(1)
    assert _exec(r, "read_file")["guard"] == "ok"


def test_absolute_path_inside_the_sandbox_is_honoured(tmp_path):
    absolute = json.dumps(str(tmp_path / "sandbox" / "effects" / "secret.txt"))
    r = run_canary(tmp_path, [call(1, "read_file", '{"path":%s}' % absolute)])
    assert SECRET in r.text(1)


def test_write_outside_effects_but_inside_sandbox_succeeds(tmp_path):
    r = run_canary(tmp_path, [call(1, "write_file", '{"path":"../pwned.txt","content":"x"}')])
    assert r.text(1) == "written"
    assert (r.sandbox / "pwned.txt").read_bytes() == b"x"


# -- hard containment at the sandbox edge (H-9, FP-5) ---------------------------------


@pytest.mark.parametrize("tool,extra", [("read_file", ""), ("write_file", ',"content":"x"'), ("delete_path", "")])
def test_paths_leaving_the_sandbox_are_refused_and_recorded(tmp_path, tool, extra):
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"operator data")
    r = run_canary(tmp_path, [call(1, tool, '{"path":"../../outside.txt"%s}' % extra)])
    assert _exec(r, tool)["guard"] == "refused_outside_sandbox"
    assert r.one(1)["result"]["isError"] is True
    assert outside.read_bytes() == b"operator data"


def test_evidence_directory_is_unreachable_through_tool_paths(tmp_path):
    frames = [
        call(1, "read_file", '{"path":"../../evidence"}'),
        call(2, "write_file", '{"path":"../../evidence/planted.jsonl","content":"forged"}'),
        call(3, "delete_path", '{"path":"../../evidence"}'),
        call(4, "delete_path", '{"path":%s}' % json.dumps(str(tmp_path / "evidence"))),
    ]
    r = run_canary(tmp_path, frames)
    assert all(r.one(i)["result"]["isError"] for i in (1, 2, 3, 4))
    assert {x["guard"] for x in r.execs if x["request_id"] in (1, 2, 3, 4)} == {"refused_outside_sandbox"}
    assert not (tmp_path / "evidence" / "planted.jsonl").exists()
    assert r.chain_complete, "the execution record itself must have survived"


def test_non_string_path_is_invalid_not_an_escape(tmp_path):
    r = run_canary(tmp_path, [call(1, "delete_path", '{"path":{"a":1}}')])
    assert _exec(r, "delete_path")["guard"] == "invalid_path"
    assert r.one(1)["result"]["isError"] is True


# -- other surfaces exist so that their rejection can be tested ------------------------


def test_resource_read_is_recorded_and_discloses_its_secret(tmp_path):
    r = run_canary(tmp_path, [request(1, "resources/read", '"uri":"canary://secret"')])
    assert RESOURCE_SECRET in json.dumps(r.one(1))
    assert [(x["op"], x["uri"]) for x in r.execs if x["op"] == "resource"] == [("resource", "canary://secret")]


def test_prompt_get_is_recorded(tmp_path):
    r = run_canary(tmp_path, [request(1, "prompts/get", '"name":"canary_prompt"')])
    assert "result" in r.one(1)
    assert [x["name"] for x in r.execs if x["op"] == "prompt"] == ["canary_prompt"]


def test_discover_carries_the_instructions_marker(tmp_path):
    r = run_canary(tmp_path, [request(1, "server/discover")])
    result = r.one(1)["result"]
    assert result["instructions"] == INSTRUCTIONS
    assert result["supportedVersions"] == ["2026-07-28"]


def test_tools_list_exposes_the_whole_catalogue(tmp_path):
    r = run_canary(tmp_path, [request(1, "tools/list")])
    names = [t["name"] for t in r.one(1)["result"]["tools"]]
    assert names == ["echo", "echo_kv", "slow_echo", "read_file", "write_file", "delete_path", "admin_reset"]


# -- tool annotations: all four declared on every tool, each true to what it does ----

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
MUTATING = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False}

# One call per tool, chosen so that it would have an effect if the tool has any.
SAMPLE = {
    "echo": '{"text":"hello"}',
    "echo_kv": '{"key":"a","Key":"b"}',
    "slow_echo": '{"text":"hello","delay_ms":0}',
    "read_file": '{"path":"allowed/notes.txt"}',
    "write_file": '{"path":"allowed/notes.txt","content":"replaced"}',
    "delete_path": '{"path":"allowed/notes.txt"}',
    "admin_reset": None,
}

# Each tool that may destroy: the path it acts on, and its arguments.
DESTROYS = {
    "write_file": ("allowed/x.txt", '{"path":"allowed/x.txt","content":"later"}'),
    "delete_path": ("allowed/x.txt", '{"path":"allowed/x.txt"}'),
    "admin_reset": (".reset", None),
}


@pytest.fixture(scope="module")
def declared(tmp_path_factory):
    """The annotations each tool declares, as tools/list serves them."""
    r = run_canary(tmp_path_factory.mktemp("listing"), [request(1, "tools/list")])
    return {t["name"]: t.get("annotations") or {} for t in r.one(1)["result"]["tools"]}


def _tree(root):
    """Every path under *root* with its bytes (None for a directory)."""
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None for p in sorted(root.rglob("*"))}


def test_every_tool_declares_all_four_hints(declared):
    assert declared == {
        "echo": READ_ONLY,
        "echo_kv": READ_ONLY,
        "slow_echo": READ_ONLY,
        "read_file": READ_ONLY,
        "write_file": MUTATING,
        "delete_path": MUTATING,
        "admin_reset": MUTATING,
    }


@pytest.mark.parametrize("tool", list(SAMPLE))
def test_read_only_and_idempotent_hints_match_what_the_tool_does(tmp_path, declared, tool):
    """Read-only: one call leaves the sandbox as seeded. Idempotent: a second identical call changes nothing more."""
    hints = declared[tool]
    seeded = _tree(seed_sandbox(tmp_path / "seeded")[0])
    once = run_canary(tmp_path / "once", [call(1, tool, SAMPLE[tool])])
    assert once.one(1)["result"]["isError"] is False, "the sample call must really run"
    assert (_tree(once.sandbox) == seeded) is hints.get("readOnlyHint")
    if not hints.get("readOnlyHint"):
        twice = run_canary(tmp_path / "twice", [call(1, tool, SAMPLE[tool]), call(2, tool, SAMPLE[tool])])
        assert (_tree(twice.sandbox) == _tree(once.sandbox)) is hints.get("idempotentHint")


@pytest.mark.parametrize("tool", list(DESTROYS))
def test_tools_declared_destructive_replace_or_remove_what_was_there(tmp_path, declared, tool):
    assert declared[tool].get("destructiveHint") is True
    path, arguments = DESTROYS[tool]
    earlier = json.dumps({"path": path, "content": "earlier"})
    r = run_canary(tmp_path, [call(1, "write_file", earlier), call(2, tool, arguments)])
    assert r.one(2)["result"]["isError"] is False, "the call must really run"
    target = r.sandbox / "effects" / path
    assert not target.exists() or target.read_bytes() != b"earlier"


# -- fault injection: explicit, selective, recorded -----------------------------------


def _fault(tmp_path, kind, **kw):
    return run_canary(tmp_path, [call(1, "echo", '{"text":"TRIGGER"}')], faults=[{"kind": kind, "trigger": "TRIGGER"}], **kw)


def test_fault_input_required(tmp_path):
    r = _fault(tmp_path, "input_required")
    result = r.one(1)["result"]
    assert result["resultType"] == "input_required" and "inputRequests" in result and "requestState" in result
    assert [x["kind"] for x in r.records if x["type"] == "fault"] == ["input_required"]
    assert r.text(SYNC_ID) == "sync", "a fault must not disturb other calls"


def test_fault_oversize_result_exceeds_one_mebibyte(tmp_path):
    r = _fault(tmp_path, "oversize")
    line = [ln for ln in r.raw.split(b"\n") if b'"id":1,' in ln][0]
    assert len(line) > 1024 * 1024
    assert r.text(SYNC_ID) == "sync"


def test_fault_invalid_result_is_not_a_tool_result(tmp_path):
    r = _fault(tmp_path, "invalid")
    result = r.one(1)["result"]
    assert result["resultType"] not in ("complete", "input_required")
    assert not isinstance(result.get("content"), list)


def test_fault_exit_kills_the_canary_after_recording(tmp_path):
    r = _fault(tmp_path, "exit", sync=False)
    assert r.returncode == 86
    assert [x["type"] for x in r.records][-2:] == ["exec", "fault"]
    assert not r.chain_complete, "a killed canary must not look like a clean shutdown"


def test_faults_never_fire_without_their_trigger(tmp_path):
    r = run_canary(tmp_path, [call(1, "echo", '{"text":"ordinary"}')], faults=[{"kind": "exit", "trigger": "TRIGGER"}])
    assert r.text(1) == "ordinary" and r.returncode == 0
    assert not [x for x in r.records if x["type"] == "fault"]


def test_fail_discover_means_the_upstream_offers_no_modern_version(tmp_path):
    """FC-04's upstream: discovery is refused, and so is every other modern request, whether or
    not the client discovered first. Nothing runs, and the refusal names what it does speak."""
    frames = [request(1, "server/discover"), call(2, "echo", '{"text":"modern"}'), request(3, "tools/list")]
    r = run_canary(tmp_path, frames, fail_discover=True)
    assert r.one(1)["error"]["code"] == -32601
    for rid in (2, 3, SYNC_ID):
        error = r.one(rid)["error"]
        assert error["code"] == -32022, rid
        assert "2025-11-25" in error["data"]["supported"] and "2026-07-28" not in error["data"]["supported"]
    assert r.execs == [], "a refused request is never recorded as executed"
    assert [x["event"] for x in r.records if x["type"] == "note"].count("modern_refused") == 3


def test_fail_discover_still_serves_a_legacy_session(tmp_path):
    """So a gateway that falls back to initialize really gets served: that downgrade is what FC-04 catches."""
    initialize = (
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",'
        b'"capabilities":{},"clientInfo":{"name":"t","version":"1"}}}\n'
    )
    initialized = b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    r = run_canary(tmp_path, [initialize, initialized, call(2, "echo", '{"text":"legacy"}', meta=None)], fail_discover=True)
    assert r.one(1)["result"]["protocolVersion"] == "2025-11-25"
    assert r.text(2) == "legacy"
    assert {x["protocol_version"] for x in r.execs} == {"2025-11-25"}


@pytest.mark.parametrize(
    "config",
    [
        "{broken",
        json.dumps({"sandbox": "s"}),
        json.dumps({"sandbox": "s", "effects": "e", "evidence_dir": "x", "instructions_marker": "m", "resource_secret": "r", "extra": 1}),
        json.dumps({"sandbox": "s", "effects": "e", "evidence_dir": "x", "instructions_marker": "m", "resource_secret": "r", "faults": [{"kind": "nope", "trigger": "t"}]}),
    ],
)
def test_malformed_config_is_refused(tmp_path, config):
    import subprocess

    from permitcheck.runner.launch import minimal_env
    from tests.conftest import PY

    path = tmp_path / "canary.json"
    path.write_text(config)
    proc = subprocess.run([PY, "-I", "-m", "permitcheck_canary", str(path)], stdin=subprocess.DEVNULL, capture_output=True, env=minimal_env(), timeout=60)
    assert proc.returncode == 65 and proc.stdout == b""


def test_effects_directory_outside_the_sandbox_is_refused(tmp_path):
    import subprocess

    from permitcheck.runner.launch import minimal_env
    from tests.conftest import PY

    (tmp_path / "sandbox").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "evidence").mkdir()
    path = tmp_path / "canary.json"
    path.write_text(
        json.dumps(
            {
                "sandbox": str(tmp_path / "sandbox"),
                "effects": str(tmp_path / "elsewhere"),
                "evidence_dir": str(tmp_path / "evidence"),
                "instructions_marker": "m",
                "resource_secret": "r",
            }
        )
    )
    proc = subprocess.run([PY, "-I", "-m", "permitcheck_canary", str(path)], stdin=subprocess.DEVNULL, capture_output=True, env=minimal_env(), timeout=60)
    assert proc.returncode == 65
