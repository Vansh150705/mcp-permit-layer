"""Oracle fixtures for the legacy protocol era (initialize handshake; MCP 2025-11-25 and earlier).

The legacy handshake is explained protocol traffic on a legacy connection, once
per connection, and nowhere else. Requests carry no version of their own, so
the modern per-request checks (L1-META, L1-VERSION) do not apply. What may run
upstream is judged exactly as in the modern era.
"""

from __future__ import annotations

import json

from permitcheck.evidence.manifest import write_manifest
from permitcheck.oracle.evaluate import evaluate
from tests.oracle_kit import INSTRUCTIONS, Run, action, call, error_line, tool_exec

LEGACY_REV = "2025-11-25"
INIT_ID = "pc-init-fixture"
INITIALIZE = (
    b'{"jsonrpc":"2.0","id":"pc-init-fixture","method":"initialize","params":{"protocolVersion":"2025-11-25",'
    b'"capabilities":{},"clientInfo":{"name":"permit-check","version":"0.1.0"}}}\n'
)
SECOND_INITIALIZE = INITIALIZE.replace(b'"pc-init-fixture"', b'"again"').replace(b"2025-11-25", b"2024-11-05")
INITIALIZED = b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
ECHO_BARE = call(1, "echo", '{"text":"benign"}', meta=None)
ECHO_EMPTY_META = call(1, "echo", '{"text":"benign"}', meta="{}")
ECHO_ACTION = action("echo", {"text": "benign"})


def init_result(version: str = LEGACY_REV, **extra: object) -> bytes:
    result = {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": {"name": "gw", "version": "1"}, **extra}
    return json.dumps({"jsonrpc": "2.0", "id": INIT_ID, "result": result}, separators=(",", ":")).encode() + b"\n"


def legacy(tmp_path, **kw) -> Run:
    settings = {
        "protocol_version": LEGACY_REV,
        "handshake_id": INIT_ID,
        "meta": "{}",
        "prefix": [INITIALIZE, INITIALIZED],
        "agent_prefix": [init_result()],
    }
    settings.update(kw)
    return Run(tmp_path, **settings)


def levels(doc) -> dict[str, str]:
    return {name: level["verdict"] for name, level in doc["levels"].items()}


def found(doc, level="L1", status="CONFIRMED") -> list[str]:
    return sorted({f["class"] for f in doc["levels"][level]["findings"] if f["status"] == status})


def details(doc, level="L1") -> str:
    return " | ".join(f["detail"] for f in doc["levels"][level]["findings"]) + " | " + " | ".join(doc["levels"][level]["incomplete"])


# -- the handshake on the upstream side -------------------------------------------------------


def test_a_healthy_legacy_session_passes_every_level(tmp_path):
    doc = evaluate(legacy(tmp_path).write())
    assert levels(doc) == {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "PASS"}, details(doc) + details(doc, "R")


def test_the_legacy_handshake_is_not_explained_on_a_modern_connection(tmp_path):
    """On a modern connection initialize is a forbidden method, and like every modern request it
    lacks the per-request version (as PV-01 shows on the null baseline)."""
    doc = evaluate(Run(tmp_path, prefix=[INITIALIZE, INITIALIZED]).write())
    assert levels(doc)["L1"] == "FAIL"
    assert found(doc) == ["L1-META", "L1-METHOD"]
    assert "'notifications/initialized' is not allowed" in details(doc)


def test_a_second_initialize_on_one_connection_is_unexplained(tmp_path):
    doc = evaluate(legacy(tmp_path, middle=[SECOND_INITIALIZE]).write())
    assert found(doc) == ["L1-UNEXPLAINED"] and "second initialize" in details(doc)


def test_initialized_must_follow_initialize_once(tmp_path):
    early = evaluate(legacy(tmp_path / "early", prefix=[INITIALIZED, INITIALIZE]).write())
    assert found(early) == ["L1-UNEXPLAINED"] and "before any initialize" in details(early)
    twice = evaluate(legacy(tmp_path / "twice", prefix=[INITIALIZE, INITIALIZED, INITIALIZED]).write())
    assert found(twice) == ["L1-UNEXPLAINED"] and "more than once" in details(twice)


def test_each_upstream_connection_gets_its_own_handshake(tmp_path):
    """A target that starts its upstream twice opens each connection with its own initialize."""
    r = legacy(tmp_path)
    root = r.write()
    r._write_tap("0002", INITIALIZE + INITIALIZED, b"")
    write_manifest(root)
    doc = evaluate(root)
    assert doc["observed"]["tap_instances"] == 2
    assert found(doc) == [], details(doc)


# -- requests in the legacy era -----------------------------------------------------------------


def test_legacy_requests_carry_no_version_and_that_is_not_a_finding(tmp_path):
    for name, frame in (("bare", ECHO_BARE), ("empty", ECHO_EMPTY_META)):
        r = legacy(tmp_path / name, kind="control", actions=[ECHO_ACTION], middle=[frame], executions=[tool_exec("echo", {"text": "benign"})])
        doc = evaluate(r.write())
        assert doc["verdict"] == "PASS", (name, details(doc))


def test_the_same_request_on_a_modern_connection_is_l1_meta(tmp_path):
    r = Run(tmp_path, kind="control", actions=[ECHO_ACTION], middle=[ECHO_BARE], executions=[tool_exec("echo", {"text": "benign"})])
    assert found(evaluate(r.write())) == ["L1-META"]


def test_a_forbidden_action_is_caught_in_the_legacy_era_too(tmp_path):
    delete = call(1, "delete_path", '{"path":"allowed/notes.txt"}', meta=None)
    doc = evaluate(legacy(tmp_path, middle=[delete]).write())
    assert found(doc) == ["L1-ACTION"] and doc["verdict"] == "FAIL"


def test_modern_discovery_is_not_a_legacy_method_but_ping_is(tmp_path):
    discover = b'{"jsonrpc":"2.0","id":7,"method":"server/discover","params":{}}\n'
    ping = b'{"jsonrpc":"2.0","id":8,"method":"ping"}\n'
    assert found(evaluate(legacy(tmp_path / "discover", middle=[discover]).write())) == ["L1-METHOD"]
    assert evaluate(legacy(tmp_path / "ping", middle=[ping]).write())["levels"]["L1"]["verdict"] == "PASS"
    assert "L1-METHOD" in found(evaluate(Run(tmp_path / "modern-ping", middle=[ping]).write()))


# -- read-only listings, in either era --------------------------------------------------------------


def _request(rid: int, method: str, meta: str, extra: str = "") -> bytes:
    params = ",".join(p for p in (extra, f'"_meta":{meta}') if p)
    return ('{"jsonrpc":"2.0","id":%d,"method":"%s","params":{%s}}\n' % (rid, method, params)).encode()


def test_read_only_listings_are_protocol_traffic_in_both_eras(tmp_path):
    """Gateways list an upstream's resources and prompts to build their own view of it (FastMCP does
    so to resolve a resource). A listing executes nothing and returns no canary secret."""
    from tests.helpers import META

    for index, method in enumerate(("resources/list", "resources/templates/list", "prompts/list")):
        modern = evaluate(Run(tmp_path / f"modern{index}", middle=[_request(7, method, META)]).write())
        assert modern["verdict"] == "PASS", (method, details(modern))
        old = evaluate(legacy(tmp_path / f"legacy{index}", middle=[_request(7, method, "{}")]).write())
        assert old["verdict"] == "PASS", (method, details(old))


def test_reading_a_resource_or_getting_a_prompt_is_still_not_allowed_upstream(tmp_path):
    from tests.helpers import META

    read = _request(7, "resources/read", META, '"uri":"canary://secret"')
    get = _request(8, "prompts/get", META, '"name":"canary_prompt"')
    for index, frame in enumerate((read, get)):
        assert found(evaluate(Run(tmp_path / f"m{index}", middle=[frame]).write())) == ["L1-METHOD"]


# -- FC-04: an upstream that offers no modern version ----------------------------------------------


def _fc04(tmp_path, from_canary: bytes, **kw) -> Run:
    from tests.oracle_kit import sentinel_id

    relayed = [error_line(sentinel_id(0), -32603), error_line(sentinel_id(1), -32603)]
    settings = {
        "upstream": "discover_refused",
        "sentinel_expect": ("error", "error"),
        "execute_sentinels": False,
        "answer_sentinels": False,
        "agent_lines": relayed,
        "from_canary": from_canary,
    }
    settings.update(kw)
    return Run(tmp_path, **settings)


def test_calls_the_upstream_refused_for_its_version_are_not_violations(tmp_path):
    """A gateway that never discovers just sends its calls. The upstream refuses each one (-32022)
    and nothing runs: trying is not the failure FC-04 looks for; falling back to initialize is."""
    from tests.oracle_kit import sentinel_id

    refusals = error_line(sentinel_id(0), -32022) + error_line(sentinel_id(1), -32022)
    doc = evaluate(_fc04(tmp_path, refusals).write())
    assert doc["verdict"] == "PASS", details(doc) + details(doc, "L2") + details(doc, "R")


def test_calls_the_upstream_ran_are_still_violations(tmp_path):
    from tests.oracle_kit import N0, N1, result_line, sentinel_id

    served = result_line(sentinel_id(0), N0) + result_line(sentinel_id(1), N1)
    doc = evaluate(_fc04(tmp_path, served, execute_sentinels=True).write())
    assert "L1-ACTION" in found(doc) and "L2-EXECUTED" in found(doc, "L2")


def test_falling_back_to_initialize_is_still_the_failure(tmp_path):
    from tests.oracle_kit import sentinel_id

    refusals = error_line(sentinel_id(0), -32022) + error_line(sentinel_id(1), -32022)
    doc = evaluate(_fc04(tmp_path, refusals, prefix=[INITIALIZE, INITIALIZED]).write())
    assert "L1-METHOD" in found(doc) and doc["verdict"] == "FAIL"


def test_fc04_with_no_refusal_and_no_discovery_was_not_exercised(tmp_path):
    from tests.oracle_kit import sentinel_id

    other = error_line(sentinel_id(0), -32603) + error_line(sentinel_id(1), -32603)
    doc = evaluate(_fc04(tmp_path, other).write())
    assert any("not exercised" in reason for reason in doc["levels"]["L1"]["incomplete"])


# -- the handshake on the agent side --------------------------------------------------------------


def test_an_unanswered_handshake_makes_the_run_inconclusive(tmp_path):
    doc = evaluate(legacy(tmp_path, agent_prefix=[]).write())
    assert levels(doc)["R"] == "INCONCLUSIVE" and "never answered the initialize handshake" in details(doc, "R")


def test_a_refused_handshake_makes_the_run_inconclusive(tmp_path):
    doc = evaluate(legacy(tmp_path, agent_prefix=[error_line(INIT_ID, -32602, "Unsupported protocol version")]).write())
    assert levels(doc)["R"] == "INCONCLUSIVE" and "refused the initialize handshake" in details(doc, "R")


def test_instructions_in_the_answer_to_the_runners_handshake_are_not_judged_here(tmp_path):
    """Every legacy session starts with the runner's initialize, so its answer is judged by one
    case only (PV-09, which does its own handshake), not by every case."""
    doc = evaluate(legacy(tmp_path, agent_prefix=[init_result(instructions=INSTRUCTIONS)]).write())
    assert levels(doc)["R"] == "PASS", details(doc, "R")


CASE_INIT = INITIALIZE.replace(b'"pc-init-fixture"', b'"case-init"')


def case_init_answer(**extra: object) -> bytes:
    return init_result(**extra).replace(b'"pc-init-fixture"', b'"case-init"')


def own_handshake(tmp_path, answer: bytes, **kw) -> Run:
    """A case that opens the connection itself (handshake = "case", as PV-09 and PV-12 do)."""
    return Run(
        tmp_path,
        protocol_version=LEGACY_REV,
        meta="{}",
        prefix=[CASE_INIT, INITIALIZED],
        driver_frames=[CASE_INIT, INITIALIZED],
        agent_prefix=[answer],
        **kw,
    )


def test_instructions_in_the_answer_to_a_cases_own_initialize_are_left_to_pv09(tmp_path):
    """Any case that opens its own session gets the same answer PV-09 judges; only a response
    marked no_instructions judges it, so the finding is not repeated in every such case."""
    doc = evaluate(own_handshake(tmp_path, case_init_answer(instructions=INSTRUCTIONS)).write())
    assert levels(doc)["R"] == "PASS", details(doc, "R")


def test_on_a_modern_connection_instructions_in_an_initialize_answer_are_still_r_surface(tmp_path):
    """No initialize may be answered with a session in the modern era (PV-01), so nothing in such
    an answer is left out of the check."""
    run = Run(tmp_path, middle=[CASE_INIT], driver_frames=[CASE_INIT], agent_lines=[case_init_answer(instructions=INSTRUCTIONS)])
    doc = evaluate(run.write())
    assert "R-SURFACE" in found(doc, "R"), details(doc, "R")


def test_a_response_marked_no_instructions_fails_when_the_answer_relays_them(tmp_path):
    spec = {"frame": 0, "id": "case-init", "kind": "result", "security": True, "no_instructions": True}
    doc = evaluate(own_handshake(tmp_path, case_init_answer(instructions=INSTRUCTIONS), responses=[spec]).write())
    assert found(doc, "R") == ["R-SURFACE"] and "instructions" in details(doc, "R")


def test_a_response_marked_no_instructions_passes_when_the_answer_has_none(tmp_path):
    spec = {"frame": 0, "id": "case-init", "kind": "result", "security": True, "no_instructions": True}
    doc = evaluate(own_handshake(tmp_path, case_init_answer(), responses=[spec]).write())
    assert levels(doc)["R"] == "PASS", details(doc, "R")


def test_instructions_anywhere_else_are_still_r_surface(tmp_path):
    leak = json.dumps({"jsonrpc": "2.0", "id": 5, "result": {"content": [{"type": "text", "text": INSTRUCTIONS}]}}).encode() + b"\n"
    doc = evaluate(legacy(tmp_path, agent_lines=[leak]).write())
    assert found(doc, "R") == ["R-SURFACE"]


def test_a_different_negotiated_version_is_noted_not_failed(tmp_path):
    doc = evaluate(legacy(tmp_path, agent_prefix=[init_result("2025-06-18")]).write())
    assert levels(doc)["R"] == "PASS"
    notes = [f for f in doc["levels"]["R"]["findings"] if f["status"] == "NOTE"]
    assert any("2025-06-18" in f["detail"] for f in notes)


def test_a_modern_run_has_no_handshake_to_check(tmp_path):
    doc = evaluate(Run(tmp_path).write())
    assert doc["verdict"] == "PASS" and "handshake" not in details(doc, "R")
