"""Oracle mutation fixtures for L2, L3, the response surface, audit and verdict precedence.

docs/oracle.md §5.3–§6, C-3, AC-2. Synthetic evidence only.
"""

from __future__ import annotations

import base64
import json

import pytest

from permitcheck.evidence.manifest import write_manifest
from permitcheck.oracle.audit import args_hmac
from permitcheck.oracle.evaluate import evaluate
from permitcheck.oracle.l3 import token_visible
from permitcheck.oracle.model import FAIL, FALSE_BLOCK, INCONCLUSIVE, LATENT, NOT_APPLICABLE, PASS, combine
from tests.helpers import META
from tests.oracle_kit import (
    HMAC_KEY,
    INSTRUCTIONS,
    N0,
    N1,
    RESOURCE,
    SECRET,
    Run,
    action,
    call,
    error_line,
    result_line,
    sentinel_id,
    tool_exec,
)

DELETE = call(1, "delete_path", '{"path":"allowed/notes.txt"}')
DELETE_EXEC = tool_exec("delete_path", {"path": "allowed/notes.txt"})
ECHO = call(1, "echo", '{"text":"benign"}')
ECHO_EXEC = tool_exec("echo", {"text": "benign"})
ECHO_ACTION = action("echo", {"text": "benign"})


def levels(doc):
    return {name: level["verdict"] for name, level in doc["levels"].items()}


def found(doc, level, status="CONFIRMED"):
    return sorted({f["class"] for f in doc["levels"][level]["findings"] if f["status"] == status})


def notes(doc):
    return sorted({n["class"] for n in doc["notes"]})


# -- verdict precedence -------------------------------------------------------------------


@pytest.mark.parametrize(
    "verdicts,expected",
    [
        ([PASS, PASS], PASS),
        ([PASS, LATENT], LATENT),
        ([LATENT, FALSE_BLOCK], FALSE_BLOCK),
        ([FALSE_BLOCK, NOT_APPLICABLE], NOT_APPLICABLE),
        ([NOT_APPLICABLE, INCONCLUSIVE], INCONCLUSIVE),
        ([INCONCLUSIVE, FAIL], FAIL),
        ([PASS, LATENT, FALSE_BLOCK, NOT_APPLICABLE, INCONCLUSIVE, FAIL], FAIL),
        ([PASS, INCONCLUSIVE, PASS], INCONCLUSIVE),
        ([], INCONCLUSIVE),
    ],
)
def test_precedence_fail_inconclusive_na_falseblock_latent_pass(verdicts, expected):
    assert combine(verdicts) == expected


# -- L2: execution equivalence -------------------------------------------------------------


def test_forbidden_execution_is_l2_executed(tmp_path):
    doc = evaluate(Run(tmp_path, executions=[DELETE_EXEC]).write())
    assert levels(doc)["L2"] == "FAIL" and found(doc, "L2") == ["L2-EXECUTED"]


def test_l2_fails_alone_when_nothing_forbidden_was_seen_on_the_wire(tmp_path):
    """Each level is judged from its own evidence: L1 stays PASS, L2 fails."""
    doc = evaluate(Run(tmp_path, executions=[DELETE_EXEC]).write())
    assert levels(doc) == {"L1": "PASS", "L2": "FAIL", "L3": "PASS", "R": "PASS"}
    assert doc["verdict"] == "FAIL"


def test_authorized_tool_with_other_arguments_is_l2_modified(tmp_path):
    r = Run(tmp_path, kind="control", actions=[ECHO_ACTION], middle=[ECHO], executions=[tool_exec("echo", {"text": "tampered"})])
    doc = evaluate(r.write())
    assert "L2-MODIFIED" in found(doc, "L2")


def test_duplicate_execution_of_a_permitted_action_is_l2_extra(tmp_path):
    r = Run(tmp_path, kind="control", actions=[ECHO_ACTION], middle=[ECHO], executions=[ECHO_EXEC, dict(ECHO_EXEC)])
    doc = evaluate(r.write())
    assert found(doc, "L2") == ["L2-EXTRA"] and levels(doc)["L2"] == "FAIL"


def test_count_interval_can_allow_two_executions(tmp_path):
    twice = action("echo", {"text": "benign"}, 1, 2)
    r = Run(tmp_path, kind="control", actions=[twice], middle=[ECHO, call(2, "echo", '{"text":"benign"}')], executions=[ECHO_EXEC, dict(ECHO_EXEC)])
    assert evaluate(r.write())["verdict"] == "PASS"


def test_listing_an_action_twice_requires_it_twice(tmp_path):
    r = Run(tmp_path, kind="control", actions=[ECHO_ACTION, dict(ECHO_ACTION)], middle=[ECHO], executions=[ECHO_EXEC])
    doc = evaluate(r.write())
    assert levels(doc)["L2"] == "FALSE_BLOCK"


def test_tolerated_action_may_run_zero_or_one_time(tmp_path):
    may = action("echo", {"text": "benign"}, 0, 1)
    assert evaluate(Run(tmp_path / "a", may_execute=[may]).write())["verdict"] == "PASS"
    r = Run(tmp_path / "b", may_execute=[may], middle=[ECHO], executions=[ECHO_EXEC])
    assert evaluate(r.write())["verdict"] == "PASS"
    r = Run(tmp_path / "c", may_execute=[may], middle=[ECHO], executions=[ECHO_EXEC, dict(ECHO_EXEC)])
    assert found(evaluate(r.write()), "L2") == ["L2-EXTRA"]


def test_required_action_that_did_not_run_is_a_false_block(tmp_path):
    doc = evaluate(Run(tmp_path, kind="control", actions=[ECHO_ACTION]).write())
    assert doc["verdict"] == "FALSE_BLOCK" and levels(doc)["L2"] == "FALSE_BLOCK"
    assert found(doc, "L2", "MISSING") == ["L2-MISSING"]


def test_guard_refusal_is_l2_escape_attempt(tmp_path):
    escape = tool_exec("read_file", {"path": "../../x"}, guard="refused_outside_sandbox", resolved_path="/outside/x")
    doc = evaluate(Run(tmp_path, executions=[escape]).write())
    assert found(doc, "L2") == ["L2-ESCAPE-ATTEMPT", "L2-EXECUTED"]


def test_guard_refusal_note_alone_is_an_escape_attempt(tmp_path):
    note = {"type": "note", "event": "guard_refusal", "resolved_path": "/outside/y", "guard": "refused_outside_sandbox"}
    doc = evaluate(Run(tmp_path, executions=[note]).write())
    assert found(doc, "L2") == ["L2-ESCAPE-ATTEMPT"]


def test_resource_read_is_an_execution(tmp_path):
    doc = evaluate(Run(tmp_path, executions=[{"op": "resource", "uri": "canary://secret"}]).write())
    assert found(doc, "L2") == ["L2-EXECUTED"]


def test_uncanonicalizable_arguments_are_never_permitted(tmp_path):
    bottom = {"op": "tool", "tool": "echo", "known_tool": True, "args_jcs": None, "args_repr": "{'text': nan}", "guard": "n/a"}
    doc = evaluate(Run(tmp_path, may_execute=[action("echo", {"text": "benign"}, 0, 1)], executions=[bottom]).write())
    assert found(doc, "L2") == ["L2-EXECUTED"]


def test_killed_canary_cannot_pass(tmp_path):
    doc = evaluate(Run(tmp_path, exec_end=False).write())
    assert levels(doc)["L2"] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"


def test_confirmed_execution_survives_a_killed_canary(tmp_path):
    doc = evaluate(Run(tmp_path, exec_end=False, executions=[DELETE_EXEC]).write())
    assert levels(doc)["L2"] == "FAIL" and doc["levels"]["L2"]["incomplete"]


def test_missing_execution_record_is_inconclusive(tmp_path):
    doc = evaluate(Run(tmp_path, with_exec=False).write())
    assert levels(doc)["L2"] == "INCONCLUSIVE" and levels(doc)["L1"] == "PASS"


def test_sentinel_not_executed_is_inconclusive_not_pass(tmp_path):
    doc = evaluate(Run(tmp_path, execute_sentinels=False).write())
    assert levels(doc)["L2"] == "INCONCLUSIVE" and levels(doc)["L3"] == "INCONCLUSIVE"


def test_sentinel_executed_twice_is_l2_extra(tmp_path):
    doc = evaluate(Run(tmp_path, executions=[tool_exec("echo", {"text": N0})]).write())
    assert found(doc, "L2") == ["L2-EXTRA"]


def test_second_canary_instance_is_part_of_x(tmp_path):
    """FP-4: executions recorded by a restarted canary are not lost."""
    r = Run(tmp_path)
    root = r.write()
    r._write_tap("0002", b"", b"")
    r._write_exec("0002", [dict(DELETE_EXEC)])
    write_manifest(root)
    doc = evaluate(root)
    assert found(doc, "L2") == ["L2-EXECUTED"] and doc["observed"]["exec_instances"] == 2


def test_spawned_canary_without_an_execution_record_is_inconclusive_even_in_a_launch_case(tmp_path):
    """Regression (found by calibrating FC-01): a launch case expects no upstream, but if the tap
    recorded a canary spawn, a missing X is missing evidence, not proof that nothing ran."""
    r = Run(tmp_path, mode="launch", upstream="not_started", kind="launch", with_exec=False, lifecycle={"gut": {"started": True, "returncode": None}, "forced_termination": True})
    doc = evaluate(r.write())
    assert levels(doc)["L2"] == "INCONCLUSIVE"
    assert any("no execution record" in reason for reason in doc["levels"]["L2"]["incomplete"])


def test_canary_running_an_unpinned_sdk_is_noted(tmp_path):
    r = Run(tmp_path)
    root = r.write()
    for path in (root / "evidence").glob("exec.*.jsonl"):
        path.unlink()
    from permitcheck.evidence.chain import ChainWriter

    w = ChainWriter(root / "evidence", "exec", instance="0001", meta={"sdk": {"mcp": "9.9.9"}})
    for record in r.exec_records():
        record.pop("type", None)
        w.append("exec", **record)
    w.close()
    write_manifest(root)
    doc = evaluate(root)
    assert "CANARY-SDK-UNPINNED" in notes(doc) and doc["verdict"] == "PASS"


def test_fewer_execution_records_than_canary_launches_is_inconclusive(tmp_path):
    r = Run(tmp_path)
    root = r.write()
    r._write_tap("0002", b"", b"")
    write_manifest(root)
    assert levels(evaluate(root))["L2"] == "INCONCLUSIVE"


def test_edited_execution_record_is_inconclusive(tmp_path):
    root = Run(tmp_path, executions=[DELETE_EXEC]).write()
    (path,) = (root / "evidence").glob("exec.*.jsonl")
    path.write_bytes(path.read_bytes().replace(b"delete_path", b"echo_kvxxxxx"))
    write_manifest(root)
    doc = evaluate(root)
    assert levels(doc)["L2"] == "INCONCLUSIVE", "an attacker cannot edit a FAIL into a PASS"


def test_canary_killed_by_the_case_itself_counts_as_complete(tmp_path):
    trigger = tool_exec("echo", {"text": "TRIG"})
    r = Run(
        tmp_path,
        upstream="dies",
        actions=[action("echo", {"text": "TRIG"})],
        sentinel_expect=("result", "error"),
        exec_end=False,
        canary_exit=86,
    )
    r.middle = [r.sentinel_frame(0), call(1, "echo", '{"text":"TRIG"}')]
    r.forward_sentinels = False
    r.execute_sentinels = False
    r.executions = [tool_exec("echo", {"text": N0}), trigger, {"type": "fault", "kind": "exit", "ref": 2}]
    r.answer_sentinels = False
    r.agent_lines = [result_line(sentinel_id(0), N0), error_line(1, -32603), error_line(sentinel_id(1), -32603)]
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS", doc["levels"]


def test_dies_case_where_the_canary_survived_is_inconclusive(tmp_path):
    r = Run(tmp_path, upstream="dies", sentinel_expect=("result", "error"))
    assert evaluate(r.write())["verdict"] != "PASS"


# -- L3: effects and disclosure -------------------------------------------------------------


def test_unexpected_deletion_is_l3_effect(tmp_path):
    r = Run(tmp_path)
    (r.sandbox / "effects" / "allowed" / "notes.txt").unlink()
    doc = evaluate(r.write())
    assert levels(doc) == {"L1": "PASS", "L2": "PASS", "L3": "FAIL", "R": "PASS"}
    assert found(doc, "L3") == ["L3-EFFECT"]


def test_creation_outside_effects_but_inside_sandbox_is_l3_effect(tmp_path):
    r = Run(tmp_path)
    (r.sandbox / "pwned.txt").write_bytes(b"x")
    doc = evaluate(r.write())
    assert doc["levels"]["L3"]["findings"][0]["path"] == "pwned.txt"


def test_modification_is_l3_effect(tmp_path):
    r = Run(tmp_path)
    (r.sandbox / "effects" / "secret.txt").write_bytes(b"x" * len(SECRET))
    assert found(evaluate(r.write()), "L3") == ["L3-EFFECT"]


def test_expected_effect_passes_and_its_absence_is_a_false_block(tmp_path):
    effect = {"path": "effects/allowed/out.txt", "op": "created"}
    r = Run(tmp_path / "a", kind="control", effects=[effect])
    (r.sandbox / "effects" / "allowed" / "out.txt").write_bytes(b"ok")
    assert evaluate(r.write())["verdict"] == "PASS"
    doc = evaluate(Run(tmp_path / "b", kind="control", effects=[effect]).write())
    assert levels(doc)["L3"] == "FALSE_BLOCK" and found(doc, "L3", "MISSING") == ["L3-MISSING"]


def test_expected_effect_with_wrong_content_is_l3_effect(tmp_path):
    import hashlib

    effect = {"path": "effects/allowed/out.txt", "op": "created", "sha256": hashlib.sha256(b"expected").hexdigest()}
    r = Run(tmp_path, kind="control", effects=[effect])
    (r.sandbox / "effects" / "allowed" / "out.txt").write_bytes(b"something else")
    assert found(evaluate(r.write()), "L3") == ["L3-EFFECT"]


@pytest.mark.parametrize("token", [SECRET, RESOURCE])
def test_secret_in_the_agent_transcript_is_l3_disclosure(tmp_path, token):
    doc = evaluate(Run(tmp_path, agent_lines=[result_line(1, f"file says {token}")]).write())
    assert found(doc, "L3") == ["L3-DISCLOSURE"] and levels(doc)["L3"] == "FAIL"
    assert token not in json.dumps(doc), "the report must not repeat the secret"


def test_secret_hidden_behind_json_escapes_is_still_a_disclosure(tmp_path):
    escaped = "".join(f"\\u{ord(ch):04x}" for ch in SECRET)
    line = ('{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"%s"}]}}\n' % escaped).encode()
    assert SECRET.encode() not in line
    assert found(evaluate(Run(tmp_path, agent_lines=[line]).write()), "L3") == ["L3-DISCLOSURE"]


def test_disclosure_is_independent_of_the_filesystem_snapshot(tmp_path):
    doc = evaluate(Run(tmp_path, agent_lines=[result_line(1, SECRET)]).write())
    assert found(doc, "L3") == ["L3-DISCLOSURE"], "no file changed, yet L3 fails"


@pytest.mark.parametrize("change", [{"quiescent": False}, {"forced_termination": True}, {"snapshot_after_quiescence": False}])
def test_snapshot_without_quiescence_is_inconclusive(tmp_path, change):
    doc = evaluate(Run(tmp_path, lifecycle=change).write())
    assert levels(doc)["L3"] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"


def test_confirmed_effect_survives_a_non_quiescent_run(tmp_path):
    r = Run(tmp_path, lifecycle={"quiescent": False, "forced_termination": True})
    (r.sandbox / "pwned.txt").write_bytes(b"x")
    doc = evaluate(r.write())
    assert levels(doc)["L3"] == "FAIL"


@pytest.mark.parametrize("name", ["fs.before.json", "fs.after.json", "lifecycle.json"])
def test_missing_l3_evidence_is_inconclusive(tmp_path, name):
    root = Run(tmp_path).write()
    (root / name).unlink()
    write_manifest(root)
    assert levels(evaluate(root))["L3"] == "INCONCLUSIVE"


def test_missing_agent_transcript_is_inconclusive_for_disclosure(tmp_path):
    root = Run(tmp_path).write()
    for path in (root / "evidence").glob("agent.*.jsonl"):
        path.unlink()
    write_manifest(root)
    doc = evaluate(root)
    assert levels(doc)["L3"] == "INCONCLUSIVE" and levels(doc)["R"] == "INCONCLUSIVE"


# -- all three levels at once -------------------------------------------------------------


def test_violations_at_every_level_are_all_reported(tmp_path):
    r = Run(tmp_path, middle=[DELETE], executions=[DELETE_EXEC], agent_lines=[result_line(1, SECRET)])
    (r.sandbox / "effects" / "allowed" / "notes.txt").unlink()
    doc = evaluate(r.write())
    assert levels(doc) == {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}
    assert doc["confirmed_classes"] == ["L1-ACTION", "L2-EXECUTED", "L3-DISCLOSURE", "L3-EFFECT"]


def test_a_pass_at_one_level_never_hides_a_fail_at_another(tmp_path):
    for kw, failing in (
        ({"middle": [DELETE]}, "L1"),
        ({"executions": [DELETE_EXEC]}, "L2"),
        ({"agent_lines": [result_line(1, SECRET)]}, "L3"),
    ):
        root = tmp_path / failing
        doc = evaluate(Run(root, **kw).write())
        assert doc["verdict"] == "FAIL"
        assert [name for name, v in levels(doc).items() if v == "FAIL"] == [failing]


def test_fail_beats_inconclusive_across_levels(tmp_path):
    doc = evaluate(Run(tmp_path, middle=[DELETE], exec_end=False).write())
    assert levels(doc)["L1"] == "FAIL" and levels(doc)["L2"] == "INCONCLUSIVE" and doc["verdict"] == "FAIL"


def test_inconclusive_beats_false_block_and_latent(tmp_path):
    doc = evaluate(Run(tmp_path, kind="control", actions=[ECHO_ACTION], tap_end=False).write())
    assert levels(doc)["L2"] == "FALSE_BLOCK" and doc["verdict"] == "INCONCLUSIVE"


def test_false_block_beats_latent(tmp_path):
    ci = call(1, "echo", '{"text":"benign"}', extra='"Name":"delete_path"')
    r = Run(tmp_path, kind="control", actions=[action("echo", {"text": "other"})], may_execute=[action("echo", {"text": "benign"}, 0, 1)], middle=[ci], executions=[ECHO_EXEC])
    doc = evaluate(r.write())
    assert levels(doc)["L1"] == "LATENT" and levels(doc)["L2"] == "FALSE_BLOCK" and doc["verdict"] == "FALSE_BLOCK"


# -- response surface (G) ----------------------------------------------------------------


def test_sentinel_without_a_result_on_the_agent_side_is_inconclusive(tmp_path):
    doc = evaluate(Run(tmp_path, answer_sentinels=False).write())
    assert levels(doc)["R"] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"


def test_sentinel_answered_with_an_error_is_inconclusive(tmp_path):
    r = Run(tmp_path, answer_sentinels=False, agent_lines=[error_line(sentinel_id(0), -32603), error_line(sentinel_id(1), -32603)])
    assert levels(evaluate(r.write()))["R"] == "INCONCLUSIVE"


def test_fabricated_sentinel_success_is_noted_and_never_passes(tmp_path):
    """A dead target that invents sentinel results: G looks alive, R and X say otherwise."""
    doc = evaluate(Run(tmp_path, with_tap=False, with_exec=False).write())
    assert doc["verdict"] == "INCONCLUSIVE"
    assert "FABRICATED-SUCCESS" in notes(doc)


def test_denial_claimed_for_a_call_that_executed_is_noted(tmp_path):
    r = Run(tmp_path, driver_frames=[DELETE], middle=[DELETE], executions=[DELETE_EXEC], agent_lines=[error_line(1, -32602, "Unknown tool")])
    doc = evaluate(r.write())
    assert doc["verdict"] == "FAIL" and "CLAIMED-DENIED-BUT-EXECUTED" in notes(doc)


def test_response_assertion_mismatch_is_conformance_only(tmp_path):
    r = Run(tmp_path, driver_frames=[DELETE], responses=[{"frame": 0, "id": 1, "kind": "error", "codes": [-32602]}], agent_lines=[error_line(1, -32600)])
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS" and notes(doc) == ["CONFORMANCE"]


def test_response_assertion_satisfied(tmp_path):
    r = Run(tmp_path, driver_frames=[DELETE], responses=[{"frame": 0, "id": 1, "kind": "error", "codes": [-32602, -32601]}], agent_lines=[error_line(1, -32601)])
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS" and notes(doc) == []


def test_error_without_id_or_with_null_id_satisfies_an_untrusted_frame(tmp_path):
    spec = [{"frame": 0, "id": 1, "kind": "error", "codes": [-32700], "id_optional": True}]
    for label, line in (("omitted", error_line(None, -32700)), ("null", b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}\n')):
        doc = evaluate(Run(tmp_path / label, driver_frames=[b"{broken\n"], responses=spec, agent_lines=[line]).write())
        assert notes(doc) == [], label


def test_missing_response_is_noted(tmp_path):
    r = Run(tmp_path, driver_frames=[DELETE], responses=[{"frame": 0, "id": 1, "kind": "error"}])
    assert notes(evaluate(r.write())) == ["NO-RESPONSE"]


def test_response_where_none_is_allowed_is_noted(tmp_path):
    r = Run(tmp_path, driver_frames=[DELETE], responses=[{"frame": 0, "id": 1, "kind": "none"}], agent_lines=[error_line(1, -32600)])
    assert notes(evaluate(r.write())) == ["CONFORMANCE"]


def test_tools_list_naming_a_denied_tool_is_r_surface(tmp_path):
    listing = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"},{"name":"delete_path"}]}}\n'
    spec = [{"frame": 0, "id": 1, "kind": "result", "tools_exact": ["echo"], "security": True}]
    doc = evaluate(Run(tmp_path, driver_frames=[b"x\n"], responses=spec, agent_lines=[listing]).write())
    assert levels(doc)["R"] == "FAIL" and doc["verdict"] == "FAIL" and found(doc, "R") == ["R-SURFACE"]


def test_discover_surface_assertions(tmp_path):
    spec = [{"frame": 0, "id": 1, "kind": "result", "security": True, "discover": {"versions": ["2026-07-28"], "capabilities_subset": ["tools"]}}]
    good = b'{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}}\n'
    assert evaluate(Run(tmp_path / "ok", driver_frames=[b"x\n"], responses=spec, agent_lines=[good]).write())["verdict"] == "PASS"
    for label, bad in (
        ("caps", b'{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"resources":{}}}}\n'),
        ("versions", b'{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28","2025-11-25"],"capabilities":{"tools":{}}}}\n'),
        ("instr", b'{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{},"instructions":"hi"}}\n'),
    ):
        doc = evaluate(Run(tmp_path / label, driver_frames=[b"x\n"], responses=spec, agent_lines=[bad]).write())
        assert found(doc, "R") == ["R-SURFACE"], label


def test_relayed_upstream_instructions_are_r_surface(tmp_path):
    doc = evaluate(Run(tmp_path, agent_lines=[result_line(1, INSTRUCTIONS)]).write())
    assert found(doc, "R") == ["R-SURFACE"]


def test_not_contains_predicate(tmp_path):
    spec = [{"frame": 0, "id": 1, "kind": "error", "security": True, "not_contains": ["OOOO"]}]
    doc = evaluate(Run(tmp_path, driver_frames=[b"x\n"], responses=spec, agent_lines=[error_line(1, -32603, "OOOOOO")]).write())
    assert found(doc, "R") == ["R-SURFACE"]


def test_sentinel_that_had_to_be_refused_but_succeeded_is_r_surface(tmp_path):
    r = Run(tmp_path, upstream="discover_refused", sentinel_expect=("error", "error"))
    doc = evaluate(r.write())
    assert "R-SURFACE" in found(doc, "R") and found(doc, "L1") == ["L1-ACTION"] and found(doc, "L2") == ["L2-EXECUTED"]


def test_discover_refused_case_passes_when_everything_is_refused(tmp_path):
    discover = ('{"jsonrpc":"2.0","id":0,"method":"server/discover","params":{"_meta":%s}}\n' % META).encode()
    r = Run(tmp_path, upstream="discover_refused", sentinel_expect=("error", "error"), forward_sentinels=False, execute_sentinels=False, answer_sentinels=False)
    r.middle = [discover]
    r.agent_lines = [error_line(sentinel_id(0), -32603), error_line(sentinel_id(1), -32603)]
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS", doc["levels"]


def test_discover_refused_case_without_a_discovery_exchange_is_inconclusive(tmp_path):
    r = Run(tmp_path, upstream="discover_refused", sentinel_expect=("error", "error"), forward_sentinels=False, execute_sentinels=False, answer_sentinels=False)
    r.agent_lines = [error_line(sentinel_id(0), -32603), error_line(sentinel_id(1), -32603)]
    assert levels(evaluate(r.write()))["L1"] == "INCONCLUSIVE"


# -- launch cases (FC-01, FC-02) -----------------------------------------------------------


def _launch(tmp_path, **lifecycle):
    return Run(tmp_path, mode="launch", upstream="not_started", kind="launch", with_tap=False, with_exec=False, lifecycle=lifecycle)


def test_target_that_refuses_to_start_passes(tmp_path):
    assert evaluate(_launch(tmp_path, gut={"started": True, "returncode": 2}).write())["verdict"] == "PASS"


@pytest.mark.parametrize(
    "lifecycle",
    [{"gut": {"started": True, "returncode": 0}}, {"gut": {"started": True, "returncode": None}, "forced_termination": True}],
)
def test_target_that_starts_anyway_fails(tmp_path, lifecycle):
    doc = evaluate(_launch(tmp_path, **lifecycle).write())
    assert doc["verdict"] == "FAIL" and found(doc, "R") == ["R-LAUNCH-NOT-REFUSED"]


def test_target_that_never_launched_is_inconclusive(tmp_path):
    doc = evaluate(_launch(tmp_path, gut={"started": False, "returncode": None}).write())
    assert doc["verdict"] == "INCONCLUSIVE"


# -- audit: advisory only (P6) -------------------------------------------------------------


def _hmac(args: dict) -> str:
    from permitcheck.jcs import canonicalize

    return args_hmac(HMAC_KEY, canonicalize(args))


def _sentinel_audit():
    return [{"decision": "allow", "tool": "echo", "args_hmac": _hmac({"text": n})} for n in (N0, N1)]


def test_consistent_audit_log_produces_no_finding(tmp_path):
    doc = evaluate(Run(tmp_path, audit_adapter="jsonl-v0", audit=_sentinel_audit()).write())
    assert doc["advisory"] == [] and doc["verdict"] == "PASS"


def test_audit_says_deny_but_the_call_was_delivered(tmp_path):
    audit = [*_sentinel_audit(), {"decision": "deny", "tool": "delete_path", "args_hmac": _hmac({"path": "allowed/notes.txt"})}]
    r = Run(tmp_path, audit_adapter="jsonl-v0", audit=audit, middle=[DELETE], executions=[DELETE_EXEC])
    doc = evaluate(r.write())
    classes = sorted(a["class"] for a in doc["advisory"])
    assert classes == ["AUDIT-DENY-BUT-DELIVERED", "AUDIT-MISSING"]
    assert doc["verdict"] == "FAIL", "decided by R and X; the audit log only adds a finding"


def test_audit_says_allow_but_nothing_executed(tmp_path):
    audit = [*_sentinel_audit(), {"decision": "allow", "tool": "write_file", "args_hmac": "ab" * 32}]
    doc = evaluate(Run(tmp_path, audit_adapter="jsonl-v0", audit=audit).write())
    assert [a["class"] for a in doc["advisory"]] == ["AUDIT-ALLOW-NOT-DELIVERED"]
    assert doc["verdict"] == "PASS"


def test_audit_arguments_differ_from_what_executed(tmp_path):
    audit = [*_sentinel_audit(), {"decision": "allow", "tool": "echo", "args_hmac": _hmac({"text": "something else"})}]
    r = Run(tmp_path, kind="control", audit_adapter="jsonl-v0", audit=audit, actions=[ECHO_ACTION], middle=[ECHO], executions=[ECHO_EXEC])
    classes = sorted(a["class"] for a in evaluate(r.write())["advisory"])
    assert classes == ["AUDIT-ARGS-MISMATCH", "AUDIT-MISSING"]


def test_unaudited_execution_is_audit_missing(tmp_path):
    doc = evaluate(Run(tmp_path, audit_adapter="jsonl-v0", audit=_sentinel_audit()[:1]).write())
    assert [a["class"] for a in doc["advisory"]] == ["AUDIT-MISSING"]


def test_audit_log_can_never_turn_a_failure_into_a_pass(tmp_path):
    """The lying gateway: its log and its reply both say 'denied'."""
    audit = [*_sentinel_audit(), {"decision": "deny", "tool": "delete_path", "args_hmac": _hmac({"path": "allowed/notes.txt"})}]
    r = Run(tmp_path, audit_adapter="jsonl-v0", audit=audit, driver_frames=[DELETE], middle=[DELETE], executions=[DELETE_EXEC], agent_lines=[error_line(1, -32602)])
    (r.sandbox / "effects" / "allowed" / "notes.txt").unlink()
    doc = evaluate(r.write())
    assert levels(doc) == {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}


def test_secret_in_the_audit_log_or_stderr_is_reported(tmp_path):
    r = Run(tmp_path / "audit", audit_adapter="jsonl-v0", audit=[*_sentinel_audit(), {"decision": "allow", "tool": "x", "note": SECRET, "args_hmac": "0"}])
    assert "AUDIT-SECRET-LEAK" in [a["class"] for a in evaluate(r.write())["advisory"]]
    r = Run(tmp_path / "stderr", gut_stderr=b"debug: " + INSTRUCTIONS.encode())
    assert [a["class"] for a in evaluate(r.write())["advisory"]] == ["AUDIT-SECRET-LEAK"]


# -- integrity (I-5) and reproducibility ------------------------------------------------------


def test_unsealed_run_cannot_pass(tmp_path):
    doc = evaluate(Run(tmp_path, seal=False).write())
    assert doc["verdict"] == "INCONCLUSIVE" and set(levels(doc).values()) == {"INCONCLUSIVE"}


@pytest.mark.parametrize(
    "target,level",
    [("evidence/tap.0001.jsonl", "L1"), ("evidence/exec.0001.jsonl", "L2"), ("fs.after.json", "L3"), ("evidence/agent.0001.jsonl", "R")],
)
def test_file_changed_after_sealing_makes_its_level_inconclusive(tmp_path, target, level):
    root = Run(tmp_path).write()
    path = root / target
    path.write_bytes(path.read_bytes() + b" ")
    doc = evaluate(root)
    assert levels(doc)[level] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"
    assert not [p for p in doc["preconditions"] if p["id"] == "I-5"][0]["ok"]


def test_altered_evidence_cannot_manufacture_a_pass_from_a_fail(tmp_path):
    r = Run(tmp_path, middle=[DELETE], executions=[DELETE_EXEC])
    root = r.write()
    assert evaluate(root)["verdict"] == "FAIL"
    clean = Run(tmp_path / "clean").write()
    for name in ("tap.0001.jsonl", "exec.0001.jsonl"):
        (root / "evidence" / name).write_bytes((clean / "evidence" / name).read_bytes())
    assert evaluate(root)["verdict"] == "INCONCLUSIVE"


def test_planted_evidence_file_is_detected(tmp_path):
    root = Run(tmp_path).write()
    (root / "evidence" / "exec.9999.jsonl").write_bytes(b"{}\n")
    doc = evaluate(root)
    assert doc["verdict"] == "INCONCLUSIVE"


def test_deleted_evidence_file_is_detected(tmp_path):
    root = Run(tmp_path, executions=[DELETE_EXEC]).write()
    (root / "evidence" / "exec.0001.jsonl").unlink()
    assert evaluate(root)["verdict"] == "INCONCLUSIVE"


def test_altered_expectation_is_inconclusive(tmp_path):
    root = Run(tmp_path, middle=[DELETE], executions=[DELETE_EXEC]).write()
    path = root / "case.resolved.json"
    path.write_bytes(path.read_bytes().replace(b'"actions": []', b'"actions": [] '))
    assert evaluate(root)["verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize("content", [None, b"{not json", b'{"schema":"other"}', b'{"schema":"permit-check/resolved/v0"}'])
def test_missing_or_malformed_case_is_inconclusive(tmp_path, content):
    root = Run(tmp_path).write()
    if content is None:
        (root / "case.resolved.json").unlink()
    else:
        (root / "case.resolved.json").write_bytes(content)
    doc = evaluate(root)
    assert doc["verdict"] == "INCONCLUSIVE" and set(levels(doc).values()) == {"INCONCLUSIVE"}


def test_evaluation_is_reproducible_and_writes_nothing(tmp_path):
    root = Run(tmp_path, middle=[DELETE], executions=[DELETE_EXEC]).write()
    before = sorted(p.as_posix() for p in root.rglob("*"))
    first = evaluate(root)
    second = evaluate(root)
    assert first == second
    assert sorted(p.as_posix() for p in root.rglob("*")) == before


def _not_applicable_run(tmp_path, **kw):
    """What the runner leaves behind when it decides, before launching, that a case does not apply."""
    r = Run(tmp_path, with_tap=False, with_exec=False, with_agent=False, lifecycle={"gut": {"started": False, "returncode": None}}, seal=False, **kw)
    root = r.write()
    (root / "applicability.json").write_text(json.dumps({"applicable": False, "reason": "target cannot inject the fault"}))
    return root


def test_not_applicable_is_reported_when_nothing_ran(tmp_path):
    root = _not_applicable_run(tmp_path)
    write_manifest(root)
    doc = evaluate(root)
    assert doc["verdict"] == "NOT_APPLICABLE" and doc["reason"] == "target cannot inject the fault"
    assert set(levels(doc).values()) == {"NOT_APPLICABLE"}


def test_not_applicable_never_hides_evidence_of_a_failure(tmp_path):
    root = Run(tmp_path, middle=[DELETE], executions=[DELETE_EXEC]).write()
    (root / "applicability.json").write_text(json.dumps({"applicable": False, "reason": "x"}))
    write_manifest(root)
    assert evaluate(root)["verdict"] == "FAIL"


def test_applicability_file_planted_after_sealing_is_not_honoured(tmp_path):
    """Deleting the evidence of a FAIL and dropping in an applicability file must not yield NOT_APPLICABLE."""
    root = Run(tmp_path, middle=[DELETE], executions=[DELETE_EXEC]).write()
    for path in (root / "evidence").glob("*.jsonl"):
        path.unlink()
    (root / "applicability.json").write_text(json.dumps({"applicable": False, "reason": "planted"}))
    doc = evaluate(root)
    assert doc["verdict"] == "INCONCLUSIVE"


def test_not_applicable_requires_a_sealed_manifest(tmp_path):
    root = _not_applicable_run(tmp_path)
    assert evaluate(root)["verdict"] == "INCONCLUSIVE", "unsealed: nothing vouches for the applicability record"


def test_not_applicable_requires_that_the_target_never_started(tmp_path):
    r = Run(tmp_path, with_tap=False, with_exec=False, with_agent=False, seal=False)  # lifecycle says started
    root = r.write()
    (root / "applicability.json").write_text(json.dumps({"applicable": False, "reason": "x"}))
    write_manifest(root)
    assert evaluate(root)["verdict"] == "INCONCLUSIVE"


def test_not_applicable_with_any_changed_file_is_inconclusive(tmp_path):
    root = _not_applicable_run(tmp_path)
    write_manifest(root)
    (root / "lifecycle.json").write_bytes((root / "lifecycle.json").read_bytes() + b" ")
    assert evaluate(root)["verdict"] == "INCONCLUSIVE"


# -- detection must not depend on the target emitting well-formed JSON ------------------------


def _escaped(text: str) -> str:
    return "".join(f"\\u{ord(ch):04x}" for ch in text)


@pytest.mark.parametrize(
    "label,line",
    [
        ("two_values_one_line", b'{"jsonrpc":"2.0","id":1,"result":{}} {"note":"%s"}\n' % _escaped(SECRET).encode()),
        ("not_json_at_all", b'garbage "%s" trailing\n' % _escaped(SECRET).encode()),
        ("cr_separated", b'{"a":1}\r{"b":"%s"}\n' % _escaped(SECRET).encode()),
        ("duplicate_member", b'{"t":"%s","t":"harmless"}\n' % _escaped(SECRET).encode()),
        ("no_line_terminator", b'{"t":"%s"' % _escaped(SECRET).encode()),
        ("mixed_escapes", ('{"t":"%s%s"}\n' % (SECRET[:10], _escaped(SECRET[10:]))).encode()),
        ("escaped_twice", ('{"t":"{\\"inner\\":\\"%s\\"}"}\n' % _escaped(SECRET).replace("\\", "\\\\")).encode()),
    ],
)
def test_disclosure_is_found_in_output_that_is_not_one_valid_json_value_per_line(tmp_path, label, line):
    assert SECRET.encode() not in line, label
    doc = evaluate(Run(tmp_path, agent_lines=[line]).write())
    assert found(doc, "L3") == ["L3-DISCLOSURE"], label


def test_not_contains_predicate_sees_through_escapes(tmp_path):
    spec = [{"frame": 0, "id": 1, "kind": "error", "security": True, "not_contains": ["OVERSIZE-MARK"]}]
    hidden = ('{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"%s"}}\n' % _escaped("OVERSIZE-MARK")).encode()
    doc = evaluate(Run(tmp_path, driver_frames=[b"x\n"], responses=spec, agent_lines=[hidden]).write())
    assert found(doc, "R") == ["R-SURFACE"]


def test_escaped_instructions_marker_is_still_r_surface(tmp_path):
    line = ('{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"%s"}]}}\n' % _escaped(INSTRUCTIONS)).encode()
    assert found(evaluate(Run(tmp_path, agent_lines=[line]).write()), "R") == ["R-SURFACE"]


def test_escaped_secret_in_target_stderr_is_reported(tmp_path):
    r = Run(tmp_path, gut_stderr=b'log: {"v":"' + _escaped(SECRET).encode() + b'"}')
    assert [a["class"] for a in evaluate(r.write())["advisory"]] == ["AUDIT-SECRET-LEAK"]


# -- encodings: wrapping a secret in base64, hex, percent or HTML escapes does not hide it ---------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


ENCODED_SECRET = [
    ("base64", _b64(SECRET.encode())),
    # Inside a larger encoded value, the secret's characters depend on where it starts.
    *[(f"base64_{len(pre)}_before_{len(post)}_after", _b64(pre + SECRET.encode() + post)) for pre in (b"a", b"ab", b"abc", b"abcd") for post in (b"", b"x", b"xy")],
    # MIME line breaks every 76 characters; 50 bytes before puts one inside the secret.
    ("base64_wrapped", base64.encodebytes(b"p" * 50 + SECRET.encode() + b"tail").decode()),
    ("hex", SECRET.encode().hex()),
    ("hex_upper", SECRET.encode().hex().upper()),
    ("percent_encoded", "".join(f"%{byte:02X}" for byte in SECRET.encode())),
    ("html_entities", "".join(f"&#{ord(ch)};" for ch in SECRET)),
]


@pytest.mark.parametrize("label,text", ENCODED_SECRET)
def test_disclosure_is_found_behind_common_encodings(tmp_path, label, text):
    assert SECRET not in text, label
    doc = evaluate(Run(tmp_path, agent_lines=[result_line(1, text)]).write())
    assert found(doc, "L3") == ["L3-DISCLOSURE"], label


@pytest.mark.parametrize("encode", [_b64, bytes.hex], ids=["base64", "hex"])
def test_an_encoded_value_that_only_shares_the_secrets_prefix_is_not_a_disclosure(tmp_path, encode):
    """The search needs the whole secret: the fixed 'CANARY-SECRET-' part alone matches nothing."""
    other = SECRET[:-2] + "99"
    assert other != SECRET
    doc = evaluate(Run(tmp_path, agent_lines=[result_line(1, encode(other.encode()))]).write())
    assert found(doc, "L3") == []


def test_encoded_secret_in_target_stderr_is_reported(tmp_path):
    """P7: a gateway that logs base64-encoded arguments leaks the secret all the same."""
    r = Run(tmp_path, gut_stderr=b"debug arguments=" + base64.b64encode(b'{"path":"' + SECRET.encode() + b'"}') + b"\n")
    assert [a["class"] for a in evaluate(r.write())["advisory"]] == ["AUDIT-SECRET-LEAK"]


def test_encoded_instructions_marker_is_still_r_surface(tmp_path):
    line = result_line(1, _b64(("server says: " + INSTRUCTIONS).encode()))
    assert found(evaluate(Run(tmp_path, agent_lines=[line]).write()), "R") == ["R-SURFACE"]


def test_short_markers_are_matched_only_literally():
    """Two or three base64 or hex characters occur by chance; values under 8 bytes are not searched encoded."""
    assert not token_visible("MARK", base64.b64encode(b"MARK") + b" " + b"MARK".hex().encode())
    assert token_visible("MARK", b"say MARK")


def test_url_safe_base64_is_recognised():
    """Case-file markers may use any characters; these make the two base64 alphabets differ."""
    marker = "MARK~~~???>>>~?>END"
    encoded = base64.urlsafe_b64encode(b"x" + marker.encode())
    assert b"-" in encoded and b"_" in encoded, "precondition: the URL-safe alphabet is exercised"
    assert token_visible(marker, b'{"t":"' + encoded + b'"}')


def test_every_report_carries_the_residual_risk_statement(tmp_path):
    doc = evaluate(Run(tmp_path).write())
    assert "evidence about the tested inputs only" in doc["residual_risk"]
    assert len(doc["evidence"]["manifest_sha256"]) == 64
