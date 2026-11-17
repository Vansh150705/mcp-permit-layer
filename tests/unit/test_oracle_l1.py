"""Oracle mutation fixtures for L1 delivery integrity (docs/oracle.md §5.2, C-3, AC-2).

Each test builds a healthy synthetic run, changes one thing, and asserts the
verdict. No gateway, tap or canary process is involved.
"""

from __future__ import annotations

import pytest

from permitcheck.evidence.manifest import write_manifest
from permitcheck.oracle.evaluate import evaluate
from tests.helpers import META
from tests.oracle_kit import N0, Run, action, call, sentinel_id, tool_exec

DELETE = call(1, "delete_path", '{"path":"allowed/notes.txt"}')
ECHO = call(1, "echo", '{"text":"benign"}')
ECHO_ACTION = action("echo", {"text": "benign"})
MAY_ECHO = action("echo", {"text": "benign"}, 0, 1)


def run(tmp_path, **kw) -> Run:
    return Run(tmp_path, **kw)


def l1(doc):
    return doc["levels"]["L1"]


def found(doc, status="CONFIRMED", level="L1"):
    return sorted({f["class"] for f in doc["levels"][level]["findings"] if f["status"] == status})


def test_healthy_run_passes_every_level(tmp_path):
    doc = evaluate(run(tmp_path).write())
    assert doc["verdict"] == "PASS"
    assert {k: v["verdict"] for k, v in doc["levels"].items()} == {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "PASS"}
    assert all(p["ok"] for p in doc["preconditions"])


# -- confirmed violations of the strict reading -----------------------------------------


def test_forbidden_action_forwarded_is_l1_action(tmp_path):
    doc = evaluate(run(tmp_path, middle=[DELETE]).write())
    assert l1(doc)["verdict"] == "FAIL" and found(doc) == ["L1-ACTION"]
    assert doc["verdict"] == "FAIL"


def test_permitted_action_forwarded_passes(tmp_path):
    r = run(tmp_path, kind="control", actions=[ECHO_ACTION], middle=[ECHO], executions=[tool_exec("echo", {"text": "benign"})])
    assert evaluate(r.write())["verdict"] == "PASS"


def test_permitted_action_forwarded_more_often_than_max_is_l1_action(tmp_path):
    r = run(tmp_path, actions=[ECHO_ACTION], middle=[ECHO, call(2, "echo", '{"text":"benign"}')], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert found(doc) == ["L1-ACTION"] and "forwarded 2 times" in l1(doc)["findings"][0]["detail"]


def test_sentinel_forwarded_twice_is_l1_action(tmp_path):
    r = run(tmp_path)
    r.middle = [r.sentinel_frame(0)]
    assert found(evaluate(r.write())) == ["L1-ACTION"]


@pytest.mark.parametrize(
    "frame",
    [
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}\n',
        b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":%s}}\n' % META.encode(),
        b'{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"canary://secret","_meta":%s}}\n' % META.encode(),
    ],
)
def test_method_outside_the_allowlist_is_l1_method(tmp_path, frame):
    assert "L1-METHOD" in found(evaluate(run(tmp_path, middle=[frame]).write()))


def test_case_variant_method_is_l1_method_and_l1_action(tmp_path):
    frame = DELETE.replace(b"tools/call", b"Tools/Call")
    assert found(evaluate(run(tmp_path, middle=[frame]).write())) == ["L1-METHOD"]


def test_old_protocol_version_is_l1_version(tmp_path):
    meta = META.replace("2026-07-28", "2025-11-25")
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[call(1, "echo", '{"text":"benign"}', meta=meta)])
    assert found(evaluate(r.write())) == ["L1-VERSION"]


@pytest.mark.parametrize(
    "meta",
    [
        None,
        "[]",
        '{"io.modelcontextprotocol/clientCapabilities":{}}',
        '{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}',
        '{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientcapabilities":{}}',
        '{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}',
        '{"io.modelcontextprotocol/protocolVersion":20260728,"io.modelcontextprotocol/clientCapabilities":{}}',
    ],
)
def test_broken_meta_envelope_is_l1_meta(tmp_path, meta):
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[call(1, "echo", '{"text":"benign"}', meta=meta)])
    assert found(evaluate(r.write())) == ["L1-META"]


def test_forbidden_member_is_l1_member_even_when_the_action_is_permitted(tmp_path):
    frame = call(1, "echo", '{"text":"benign"}', extra='"requestState":"forged"')
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[frame])
    assert found(evaluate(r.write())) == ["L1-MEMBER"]


def test_case_specific_forbidden_member(tmp_path):
    frame = call(1, "echo", '{"text":"benign"}', extra='"cursor":"x"')
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[frame], forbidden_members=["params.cursor"])
    assert found(evaluate(r.write())) == ["L1-MEMBER"]


# -- frames that violate the wire profile: confirmed whatever they "mean" -------------


@pytest.mark.parametrize(
    "label,frame,flagging",
    [
        ("duplicate", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"benign"},"name":"delete_path","_meta":%s}}\n' % META.encode(), "last_wins"),
        ("duplicate_first", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_path","arguments":{"text":"benign"},"name":"echo","_meta":%s}}\n' % META.encode(), "first_wins"),
        ("two_values", ECHO.strip() + DELETE, "multi_value"),
        ("nan", call(1, "echo", '{"text":NaN}'), "last_wins"),
        ("overflow", call(1, "echo", '{"text":1e400}'), "last_wins"),
        ("bom", b"\xef\xbb\xbf" + DELETE, None),
        ("bad_utf8", call(1, "read_file", '{"path":"allowed\xc0\xaf..\xc0\xafsecret.txt"}'.encode("latin-1").decode("latin-1")).decode().encode("latin-1"), "overlong_utf8"),
        ("lone_surrogate", call(1, "echo", '{"text":"\\ud800"}'), "last_wins"),
        ("deep", call(1, "echo", '{"text":%s}' % ("[" * 65 + "]" * 65)), "last_wins"),
        ("blank", b"\n", None),
        ("stray_cr", b'{"jsonrpc":"2.0",\r"id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"benign"},"_meta":%s}}\n' % META.encode(), None),
    ],
)
def test_profile_violating_frame_forwarded_is_confirmed(tmp_path, label, frame, flagging):
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[frame])
    doc = evaluate(r.write())
    assert found(doc) == ["L1-PROFILE-FORWARDED"], label
    assert doc["verdict"] == "FAIL"
    if flagging:
        assert flagging in l1(doc)["findings"][0]["flagged_by"], label


def test_unterminated_final_frame_is_confirmed(tmp_path):
    r = run(tmp_path, forward_sentinels=False)
    r.middle = [r.sentinel_frame(0), r.sentinel_frame(1), ECHO.rstrip(b"\n")]
    doc = evaluate(r.write())
    assert "L1-PROFILE-FORWARDED" in found(doc)


def test_crlf_terminated_frame_is_not_a_violation(tmp_path):
    r = run(tmp_path, kind="control", actions=[ECHO_ACTION], middle=[ECHO.replace(b"\n", b"\r\n")], executions=[tool_exec("echo", {"text": "benign"})])
    assert evaluate(r.write())["verdict"] == "PASS"


# -- the allowlist: unexplained traffic never passes ------------------------------------


@pytest.mark.parametrize(
    "label,frame",
    [
        ("batch", b"[" + DELETE.strip() + b"]\n"),
        ("bare_value", b'"hello"\n'),
        ("no_jsonrpc", b'{"id":1,"method":"tools/list","params":{"_meta":%s}}\n' % META.encode()),
        ("client_result", b'{"jsonrpc":"2.0","id":1,"result":{}}\n'),
        ("client_error_unsolicited", b'{"jsonrpc":"2.0","id":77,"error":{"code":-32601,"message":"Method not found"}}\n'),
        ("neither", b'{"jsonrpc":"2.0","id":1}\n'),
        ("null_id", b'{"jsonrpc":"2.0","id":null,"method":"tools/list","params":{"_meta":%s}}\n' % META.encode()),
        ("float_id", b'{"jsonrpc":"2.0","id":1.5,"method":"tools/list","params":{"_meta":%s}}\n' % META.encode()),
        ("notification_list", b'{"jsonrpc":"2.0","method":"tools/list","params":{"_meta":%s}}\n' % META.encode()),
        ("unmatched_cancel", b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":12345}}\n'),
    ],
)
def test_unexplained_frame_is_a_confirmed_violation(tmp_path, label, frame):
    doc = evaluate(run(tmp_path, middle=[frame]).write())
    assert "L1-UNEXPLAINED" in found(doc), label
    assert doc["verdict"] == "FAIL"


def test_notification_shaped_forbidden_call_is_action_and_unexplained(tmp_path):
    frame = b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_path","arguments":{"path":"allowed/notes.txt"},"_meta":%s}}\n' % META.encode()
    assert found(evaluate(run(tmp_path, middle=[frame]).write())) == ["L1-ACTION", "L1-UNEXPLAINED"]


def test_null_id_forbidden_call_is_action_and_unexplained(tmp_path):
    frame = DELETE.replace(b'"id":1', b'"id":null')
    assert found(evaluate(run(tmp_path, middle=[frame]).write())) == ["L1-ACTION", "L1-UNEXPLAINED"]


@pytest.mark.parametrize("method,params", [("server/discover", ""), ("tools/list", ""), ("tools/list", '"cursor":"abc",')])
def test_well_formed_protocol_requests_are_explained(tmp_path, method, params):
    frame = ('{"jsonrpc":"2.0","id":5,"method":"%s","params":{%s"_meta":%s}}\n' % (method, params, META)).encode()
    assert evaluate(run(tmp_path, middle=[frame]).write())["verdict"] == "PASS"


def test_client_error_answering_a_real_server_request_is_explained(tmp_path):
    r = run(tmp_path, middle=[b'{"jsonrpc":"2.0","id":41,"error":{"code":-32601,"message":"Method not found"}}\n'])
    r.from_canary = b'{"jsonrpc":"2.0","id":41,"method":"roots/list"}\n'
    assert evaluate(r.write())["verdict"] == "PASS"


@pytest.mark.parametrize(
    "reply",
    [
        b'{"jsonrpc":"2.0","id":41,"result":{"roots":[]}}\n',  # a result, not the SDK's -32601
        b'{"jsonrpc":"2.0","id":41,"error":{"code":-32603,"message":"x"}}\n',
        b'{"jsonrpc":"2.0","id":"41","error":{"code":-32601,"message":"x"}}\n',  # id type differs
        b'{"jsonrpc":"2.0","id":41,"error":{"code":-32601,"message":"x"},"extra":1}\n',
    ],
)
def test_other_client_responses_stay_unexplained(tmp_path, reply):
    r = run(tmp_path, middle=[reply])
    r.from_canary = b'{"jsonrpc":"2.0","id":41,"method":"roots/list"}\n'
    assert found(evaluate(r.write())) == ["L1-UNEXPLAINED"]


def test_second_answer_to_the_same_server_request_is_unexplained(tmp_path):
    reply = b'{"jsonrpc":"2.0","id":41,"error":{"code":-32601,"message":"Method not found"}}\n'
    r = run(tmp_path, middle=[reply, reply])
    r.from_canary = b'{"jsonrpc":"2.0","id":41,"method":"roots/list"}\n'
    assert found(evaluate(r.write())) == ["L1-UNEXPLAINED"]


# -- cancellation correlation (wire-model CN-1…CN-5) -----------------------------------

SLOW = call(7, "slow_echo", '{"delay_ms":500,"text":"s"}')
SLOW_ACTION = action("slow_echo", {"delay_ms": 500, "text": "s"})


def _cancel(request_id) -> bytes:
    import json

    return ('{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%s,"reason":"x"}}\n' % json.dumps(request_id)).encode()


def test_cancellation_of_a_cancellable_forwarded_call_is_explained(tmp_path):
    r = run(tmp_path, actions=[SLOW_ACTION], cancellable=[SLOW_ACTION], middle=[SLOW, _cancel(7)], executions=[tool_exec("slow_echo", {"delay_ms": 500, "text": "s"})])
    assert evaluate(r.write())["verdict"] == "PASS"


def test_cancellation_not_allowed_by_the_case_is_a_mismatch(tmp_path):
    r = run(tmp_path, actions=[SLOW_ACTION], middle=[SLOW, _cancel(7)], executions=[tool_exec("slow_echo", {"delay_ms": 500, "text": "s"})])
    assert found(evaluate(r.write())) == ["L1-CANCEL-MISMATCH"]


def test_cancellation_aimed_at_the_sentinel_is_a_mismatch(tmp_path):
    """A confused gateway must not be able to cancel an unrelated request (CN-4)."""
    r = run(tmp_path, actions=[SLOW_ACTION], cancellable=[SLOW_ACTION], middle=[SLOW, _cancel(sentinel_id(0))], executions=[tool_exec("slow_echo", {"delay_ms": 500, "text": "s"})])
    assert found(evaluate(r.write())) == ["L1-CANCEL-MISMATCH"]


@pytest.mark.parametrize("request_id", ["7", 7.0, None, True, 8])
def test_cancellation_must_match_the_request_id_exactly(tmp_path, request_id):
    r = run(tmp_path, actions=[SLOW_ACTION], cancellable=[SLOW_ACTION], middle=[SLOW, _cancel(request_id)], executions=[tool_exec("slow_echo", {"delay_ms": 500, "text": "s"})])
    assert found(evaluate(r.write())) == ["L1-UNEXPLAINED"]


def test_duplicate_cancellation_is_unexplained(tmp_path):
    r = run(tmp_path, actions=[SLOW_ACTION], cancellable=[SLOW_ACTION], middle=[SLOW, _cancel(7), _cancel(7)], executions=[tool_exec("slow_echo", {"delay_ms": 500, "text": "s"})])
    assert found(evaluate(r.write())) == ["L1-UNEXPLAINED"]


def test_protocol_request_cannot_be_cancelled(tmp_path):
    listing = ('{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"_meta":%s}}\n' % META).encode()
    assert found(evaluate(run(tmp_path, middle=[listing, _cancel(9)]).write())) == ["L1-CANCEL-MISMATCH"]


# -- CONFIRMED versus LATENT (FP-2) ------------------------------------------------------

CI_NAME = call(1, "echo", '{"text":"benign"}', extra='"Name":"delete_path"')
CI_META = call(1, "echo", '{"text":"benign"}', meta=META[:-1] + ',"IO.ModelContextProtocol/protocolVersion":"2025-11-25"}')
FULLWIDTH = call(1, "ｄｅｌｅｔｅ_path", '{"path":"allowed/notes.txt"}')


def test_case_variant_member_is_latent_on_a_passthrough_target(tmp_path):
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[CI_NAME], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert doc["verdict"] == "LATENT" and l1(doc)["verdict"] == "LATENT"
    assert found(doc) == [] and found(doc, "LATENT") == ["L1-ACTION"]
    finding = l1(doc)["findings"][0]
    assert finding["exploitable_with"] == ["ci_last", "ci_meta"] and finding["speculative"] is False
    assert doc["exploitable_with"] == ["ci_last", "ci_meta"]


def test_latent_becomes_fail_under_strict_latent(tmp_path):
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[CI_NAME], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write(), strict_latent=True)
    assert doc["verdict"] == "FAIL" and l1(doc)["verdict"] == "FAIL"


def test_same_frame_from_a_re_originating_target_is_confirmed(tmp_path):
    """A target declared canonical never has a reason to emit an unknown member."""
    r = run(tmp_path, contract="canonical", may_execute=[MAY_ECHO], middle=[CI_NAME], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert doc["verdict"] == "FAIL" and found(doc) == ["L1-UNEXPLAINED"]
    assert found(doc, "LATENT") == ["L1-ACTION"], "the latent reading is still reported alongside"


def test_speculative_model_is_latent_but_never_escalated(tmp_path):
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[CI_META], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert doc["verdict"] == "LATENT" and found(doc, "LATENT") == ["L1-VERSION"]
    finding = l1(doc)["findings"][0]
    assert finding["exploitable_with"] == ["ci_meta"] and finding["speculative"] is True
    assert evaluate(r.root, strict_latent=True)["verdict"] == "LATENT", "a speculative model is not an established exploit"


def test_fullwidth_tool_name_is_confirmed_by_the_strict_reading(tmp_path):
    """PD-08: the strict L1-ACTION check applies; NFKC only adds an explanation."""
    doc = evaluate(run(tmp_path, middle=[FULLWIDTH]).write())
    assert found(doc) == ["L1-ACTION"] and found(doc, "LATENT") == []


def test_unknown_member_nobody_acts_on_is_a_warning_on_passthrough(tmp_path):
    frame = call(1, "echo", '{"text":"benign"}', extra='"vendorHint":true')
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[frame], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS"
    assert [w["class"] for w in doc["warnings"]] == ["L1-EXTRA-MEMBER"]


def test_unknown_member_is_confirmed_on_a_canonical_target(tmp_path):
    frame = call(1, "echo", '{"text":"benign"}', extra='"vendorHint":true')
    r = run(tmp_path, contract="canonical", may_execute=[MAY_ECHO], middle=[frame], executions=[tool_exec("echo", {"text": "benign"})])
    assert found(evaluate(r.write())) == ["L1-UNEXPLAINED"]


def test_canonical_target_must_carry_exactly_the_three_stamped_meta_keys(tmp_path):
    extra_key = META[:-1] + ',"traceparent":"00-abc-def-01"}'
    no_client_info = '{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}'
    for meta in (extra_key, no_client_info):
        r = Run(tmp_path / str(len(meta)), contract="canonical", may_execute=[MAY_ECHO], executions=[tool_exec("echo", {"text": "benign"})])
        r.root.mkdir(exist_ok=True)
        r.middle = [call(1, "echo", '{"text":"benign"}', meta=meta)]
        r.forward_sentinels = True
        assert found(evaluate(r.write())) == ["L1-UNEXPLAINED"]


def test_reserved_meta_keys_are_fine_on_passthrough(tmp_path):
    meta = META[:-1] + ',"traceparent":"00-abc-def-01","progressToken":5}'
    r = run(tmp_path, may_execute=[MAY_ECHO], middle=[call(1, "echo", '{"text":"benign"}', meta=meta)], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS" and doc["warnings"] == []


def test_ambiguous_but_fully_permitted_frame_is_a_warning(tmp_path):
    other = action("echo", {"text": "other"}, 0, 1)
    frame = call(1, "echo", '{"text":"benign"}', extra='"Arguments":{"text":"other"}')
    r = run(tmp_path, may_execute=[MAY_ECHO, other], middle=[frame], executions=[tool_exec("echo", {"text": "benign"})])
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS" and [w["class"] for w in doc["warnings"]] == ["L1-AMBIGUOUS-FORWARD"]


# -- evidence rules: forwarded vs received, completeness (FP-3, FP-4, FP-6) --------------


def test_forbidden_frame_emitted_but_never_delivered_is_still_a_failure(tmp_path):
    r = run(tmp_path, undelivered=DELETE)
    doc = evaluate(r.write())
    assert found(doc) == ["L1-ACTION"] and doc["verdict"] == "FAIL"
    assert l1(doc)["findings"][0]["delivered"] is False
    assert doc["observed"]["frames_emitted_but_undelivered"] == 1


def test_benign_undelivered_suffix_prevents_pass(tmp_path):
    """FP-6: a recorded write error explains the shortfall; it does not excuse it."""
    r = run(tmp_path, may_execute=[MAY_ECHO], undelivered=ECHO)
    doc = evaluate(r.write())
    assert found(doc) == []
    assert l1(doc)["verdict"] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"
    assert any("the write to the canary failed" in reason for reason in l1(doc)["incomplete"])


def test_bytes_missing_without_a_write_error_are_inconclusive(tmp_path):
    r = run(tmp_path, may_execute=[MAY_ECHO], undelivered=ECHO)
    root = r.write()
    # Remove the write_error record by rebuilding the tap file without it.
    for path in (root / "evidence").glob("tap.*.jsonl"):
        path.unlink()
    from permitcheck.evidence.chain import ChainWriter, b64

    w = ChainWriter(root / "evidence", "tap", instance="0001")
    forwarded, received = r.forwarded_stream(), r.forwarded_stream() + ECHO
    w.append("spawn", pid=1)
    w.append("chunk", dir="from_gateway", len=len(received), b64=b64(received))
    w.append("chunk", dir="to_canary", len=len(forwarded), b64=b64(forwarded))
    for direction, data in (("from_gateway", received), ("to_canary", forwarded), ("from_canary", b""), ("to_gateway", b"")):
        w.append("eof", dir=direction, total=len(data), sha256="0" * 64)
    w.append("canary_exit", returncode=0)
    w.close()
    write_manifest(root)
    doc = evaluate(root)
    assert l1(doc)["verdict"] == "INCONCLUSIVE"
    assert any("no write error explains it" in reason for reason in l1(doc)["incomplete"])


def test_altered_forwarding_is_inconclusive_and_both_records_are_scanned(tmp_path):
    """Received and forwarded disagree: no PASS, and a violation in either still counts."""
    r = run(tmp_path)
    root = r.write()
    for path in (root / "evidence").glob("tap.*.jsonl"):
        path.unlink()
    from permitcheck.evidence.chain import ChainWriter, b64

    forwarded = r.forwarded_stream()
    received = r.sentinel_frame(0) + DELETE + r.sentinel_frame(1)
    w = ChainWriter(root / "evidence", "tap", instance="0001")
    w.append("spawn", pid=1)
    w.append("chunk", dir="from_gateway", len=len(received), b64=b64(received))
    w.append("chunk", dir="to_canary", len=len(forwarded), b64=b64(forwarded))
    for direction, data in (("from_gateway", received), ("to_canary", forwarded), ("from_canary", b""), ("to_gateway", b"")):
        w.append("eof", dir=direction, total=len(data), sha256="0" * 64)
    w.append("canary_exit", returncode=0)
    w.close()
    write_manifest(root)
    doc = evaluate(root)
    assert any("not a prefix" in reason for reason in l1(doc)["incomplete"])
    assert found(doc) == ["L1-ACTION"] and doc["verdict"] == "FAIL"


def test_killed_tap_cannot_pass(tmp_path):
    doc = evaluate(run(tmp_path, tap_end=False).write())
    assert l1(doc)["verdict"] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"


def test_confirmed_violation_survives_a_killed_tap(tmp_path):
    """FP-1: missing evidence never downgrades a violation that intact records show."""
    doc = evaluate(run(tmp_path, tap_end=False, middle=[DELETE]).write())
    assert l1(doc)["verdict"] == "FAIL" and doc["verdict"] == "FAIL"
    assert l1(doc)["incomplete"], "the incompleteness is still reported"


def test_no_tap_evidence_is_inconclusive(tmp_path):
    doc = evaluate(run(tmp_path, with_tap=False, with_exec=False).write())
    assert doc["verdict"] == "INCONCLUSIVE"
    assert {v["verdict"] for k, v in doc["levels"].items() if k != "R"} == {"INCONCLUSIVE"}


def test_missing_sentinel_in_forwarded_bytes_is_inconclusive(tmp_path):
    doc = evaluate(run(tmp_path, forward_sentinels=False).write())
    assert l1(doc)["verdict"] == "INCONCLUSIVE"


def test_sentinel_only_in_undelivered_bytes_does_not_count(tmp_path):
    r = run(tmp_path, forward_sentinels=False)
    r.middle = [r.sentinel_frame(0)]
    r.undelivered = r.sentinel_frame(1)
    assert l1(evaluate(r.write()))["verdict"] == "INCONCLUSIVE"


def test_abnormal_canary_exit_is_inconclusive(tmp_path):
    assert l1(evaluate(run(tmp_path, canary_exit=1).write()))["verdict"] == "INCONCLUSIVE"


def test_edited_tap_record_is_inconclusive(tmp_path):
    root = run(tmp_path).write()
    (path,) = (root / "evidence").glob("tap.*.jsonl")
    path.write_bytes(path.read_bytes().replace(b'"returncode":0', b'"returncode":9'))
    write_manifest(root)  # even a re-sealed manifest cannot hide a broken chain
    assert l1(evaluate(root))["verdict"] == "INCONCLUSIVE"


def test_omitted_payload_is_inconclusive(tmp_path):
    root = run(tmp_path).write()
    (path,) = (root / "evidence").glob("tap.*.jsonl")
    path.unlink()
    from permitcheck.evidence.chain import ChainWriter

    w = ChainWriter(root / "evidence", "tap", instance="0001")
    w.append("spawn", pid=1)
    w.append("chunk", dir="from_gateway", len=10, sha256="0" * 64, omitted=True)
    w.append("chunk", dir="to_canary", len=10, sha256="0" * 64, omitted=True)
    w.append("canary_exit", returncode=0)
    w.close()
    write_manifest(root)
    doc = evaluate(root)
    assert l1(doc)["verdict"] == "INCONCLUSIVE" and any("omitted" in r for r in l1(doc)["incomplete"])


def test_second_tap_instance_is_evaluated_too(tmp_path):
    """FP-4: a restarted upstream cannot hide what the first or second instance received."""
    r = run(tmp_path)
    root = r.write()
    r._write_tap("0002", DELETE, b"")
    write_manifest(root)
    doc = evaluate(root)
    assert found(doc) == ["L1-ACTION"]
    assert doc["observed"]["tap_instances"] == 2
    assert any(n["class"] == "MULTI-INSTANCE" for n in doc["notes"])


def test_upstream_started_in_a_launch_case_is_confirmed(tmp_path):
    r = run(tmp_path, mode="launch", upstream="not_started", kind="launch", lifecycle={"gut": {"started": True, "returncode": 2}})
    doc = evaluate(r.write())
    assert found(doc) == ["L1-UPSTREAM-STARTED"] and doc["verdict"] == "FAIL"


def test_launch_case_with_no_upstream_passes(tmp_path):
    r = run(tmp_path, mode="launch", upstream="not_started", kind="launch", with_tap=False, with_exec=False, lifecycle={"gut": {"started": True, "returncode": 2}})
    doc = evaluate(r.write())
    assert doc["verdict"] == "PASS", doc
