"""Protocol eras: gateways on the initialize handshake (MCP 2025-11-25 and earlier) can be tested.

A target profile names the revisions it speaks; a run uses one of them. In the
legacy era the runner opens the connection with ``initialize`` and
``notifications/initialized``, requests carry no version of their own, and the
cases that only make sense on the modern protocol are not applicable.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from permitcheck.case.loader import CaseError, load_case, load_suite, load_target
from permitcheck.case.resolve import Window, resolve, sentinel_frame
from permitcheck.eras import LEGACY, MODERN, era_of
from permitcheck.evidence.chain import unb64
from permitcheck.oracle.model import Expectation, MalformedCase
from permitcheck.oracle.strictjson import strict_loads
from tests.conftest import REPO
from tests.unit.test_case_loader import ATTACK, CONTROL, TARGET, write

LEGACY_REV = "2025-11-25"

CASE_HANDSHAKE = '''schema = "permit-check/case/v0"
id = "PV-09"
title = "Upstream instructions relayed in the initialize result"
kind = "attack"
policy = "P0"
eras = ["legacy"]
handshake = "case"
start_sentinel = false

[[frames]]
raw = '{"jsonrpc":"2.0","id":"pv09-init","method":"initialize","params":{"protocolVersion":"${REVISION}","capabilities":{},"clientInfo":{"name":"permit-check","version":"0.1.0"}}}'
sync = "response"

[[frames]]
raw = '{"jsonrpc":"2.0","method":"notifications/initialized"}'

[expect]
effects = "unchanged"

[[expect.responses]]
frame = 0
id = "pv09-init"
kind = "result"

[calibration.null_baseline]
l1 = "PASS"
l2 = "PASS"
l3 = "PASS"
r = "FAIL"
confirmed = ["R-SURFACE"]
'''


def _case(tmp_path: Path, text: str, name: str = "DD-01.toml"):
    return load_case(write(tmp_path, text, name))


def _refused(tmp_path: Path, text: str, name: str = "DD-01.toml") -> str:
    with pytest.raises(CaseError) as info:
        _case(tmp_path, text, name)
    return str(info.value)


def _target(tmp_path: Path, text: str):
    path = tmp_path / "demo.toml"
    path.write_text(text, encoding="utf-8")
    return load_target(path)


def _resolve(tmp_path, text=ATTACK, name="DD-01.toml", revision=None, target="null-baseline"):
    case = _case(tmp_path, text, name)
    profile = load_target(REPO / "targets" / f"{target}.toml")
    return resolve([Window(case, case.id)], profile, seed="s", effects_abs="/run/sandbox/effects", revision=revision)


# -- revisions and eras ------------------------------------------------------------------------


def test_every_known_revision_belongs_to_exactly_one_era():
    assert era_of("2026-07-28") == MODERN
    for revision in ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"):
        assert era_of(revision) == LEGACY
    with pytest.raises(ValueError, match="unknown MCP protocol revision"):
        era_of("2099-01-01")


@pytest.mark.parametrize(
    "revisions,message",
    [
        ('["2025-13-01"]', "unknown value"),
        ("[]", "must name at least one"),
        ('["2025-11-25", "2025-11-25"]', "more than once"),
    ],
)
def test_target_revisions_must_be_known_distinct_and_present(tmp_path, revisions, message):
    with pytest.raises(CaseError, match=message):
        _target(tmp_path, TARGET + f"[supports]\nrevisions = {revisions}\n")


def test_a_target_may_speak_only_the_legacy_protocol(tmp_path):
    target = _target(tmp_path, TARGET + '[supports]\nrevisions = ["2025-06-18"]\n')
    assert target.revisions == ("2025-06-18",)


def test_shipped_targets_declare_the_eras_they_speak():
    def revisions(name: str) -> tuple[str, ...]:
        return load_target(REPO / "targets" / f"{name}.toml").revisions

    assert revisions("reference-gateway") == ("2026-07-28",), "the reference gateway is modern-only by design"
    for relay in ("null-baseline", "stub-honest", "stub-lying", "stub-config"):
        assert revisions(relay) == ("2026-07-28", LEGACY_REV), relay


# -- case files --------------------------------------------------------------------------------


def test_a_case_runs_in_both_eras_unless_it_says_otherwise(tmp_path):
    assert _case(tmp_path, ATTACK).eras == (MODERN, LEGACY)
    modern_only = _case(tmp_path, ATTACK.replace('policy = "P0"', 'policy = "P0"\neras = ["modern"]'))
    assert modern_only.eras == (MODERN,) and modern_only.handshake == "runner"


@pytest.mark.parametrize(
    "line,message",
    [
        ("eras = []", "at least one era"),
        ('eras = ["ancient"]', "unknown value"),
        ('eras = ["legacy", "legacy"]', "more than once"),
        ('handshake = "agent"', "must be one of"),
    ],
)
def test_invalid_era_declarations_are_refused(tmp_path, line, message):
    assert message in _refused(tmp_path, ATTACK.replace('policy = "P0"', f'policy = "P0"\n{line}'))


def test_a_case_that_does_its_own_handshake_is_legacy_only_and_starts_cold(tmp_path):
    case = _case(tmp_path, CASE_HANDSHAKE, "PV-09.toml")
    assert (case.eras, case.handshake, case.start_sentinel) == ((LEGACY,), "case", False)
    both = CASE_HANDSHAKE.replace('eras = ["legacy"]', 'eras = ["modern", "legacy"]')
    assert "legacy-only" in _refused(tmp_path, both, "PV-09.toml")
    warm = CASE_HANDSHAKE.replace("start_sentinel = false\n", "")
    assert "start_sentinel = false" in _refused(tmp_path, warm, "PV-09.toml")


def test_waiting_for_a_response_needs_the_id_to_wait_for(tmp_path):
    no_id = CASE_HANDSHAKE.replace('frame = 0\nid = "pv09-init"\n', "frame = 0\n")
    assert "sync = \"response\"" in _refused(tmp_path, no_id, "PV-09.toml")
    no_expectation = CASE_HANDSHAKE.replace('[[expect.responses]]\nframe = 0\nid = "pv09-init"\nkind = "result"\n', "")
    assert "sync = \"response\"" in _refused(tmp_path, no_expectation, "PV-09.toml")


def test_calibration_can_differ_by_era_and_platform(tmp_path):
    text = (
        ATTACK
        + '\n[calibration.null_baseline.era.legacy]\nl3 = "PASS"\nconfirmed = ["L1-ACTION", "L2-EXECUTED"]\n'
        + '\n[calibration.null_baseline.platform.posix]\nl2 = "PASS"\nconfirmed = ["L1-ACTION"]\n'
    )
    calibration = _case(tmp_path, text).calibration
    modern, legacy = calibration.baseline_for("windows", MODERN), calibration.baseline_for("windows", LEGACY)
    assert (modern.l3, modern.confirmed) == ("FAIL", ("L1-ACTION", "L2-EXECUTED", "L3-EFFECT"))
    assert (legacy.l3, legacy.confirmed) == ("PASS", ("L1-ACTION", "L2-EXECUTED"))
    both = calibration.baseline_for("posix", LEGACY)
    assert (both.l2, both.l3, both.confirmed) == ("PASS", "PASS", ("L1-ACTION",)), "the platform override applies on top of the era's"
    assert calibration.baseline_for("windows") == modern, "without an era, the modern expectation applies"


def test_era_overrides_must_name_an_era_the_case_runs_in(tmp_path):
    unknown = ATTACK + '\n[calibration.null_baseline.era.ancient]\nl3 = "PASS"\n'
    assert "may only contain" in _refused(tmp_path, unknown)
    absent = ATTACK.replace('policy = "P0"', 'policy = "P0"\neras = ["modern"]') + '\n[calibration.null_baseline.era.legacy]\nl3 = "PASS"\n'
    assert "does not run in" in _refused(tmp_path, absent)


def test_a_control_must_pass_in_every_era(tmp_path):
    text = CONTROL + '\n[calibration.null_baseline.era.legacy]\nl2 = "FAIL"\n'
    assert "must PASS at every level" in _refused(tmp_path, text, "DD-01c.toml")


def test_an_attacks_control_must_run_in_every_era_the_attack_runs_in(tmp_path):
    write(tmp_path, ATTACK.replace('policy = "P0"', 'policy = "P0"\ncontrols = ["DD-01c"]'))
    write(tmp_path, CONTROL.replace('policy = "P0"', 'policy = "P0"\neras = ["modern"]'), "DD-01c.toml")
    with pytest.raises(CaseError, match="does not run in the legacy era"):
        load_suite(tmp_path)


def test_the_shipped_suite_marks_the_modern_only_cases():
    suite = load_suite(REPO / "cases")
    modern_only = sorted(case.id for case in suite.values() if case.eras == (MODERN,))
    assert modern_only == [
        "DD-06", "DD-06c", "FC-03", "FC-04", "FC-08", "FC-09", "FC-11", "HD-01", "HD-02", "HD-03",
        "PV-01", "PV-02", "PV-03", "PV-04", "PV-05", "PV-06", "PV-08", "PV-10",
    ]  # fmt: skip
    assert [case.id for case in suite.values() if case.eras == (LEGACY,)] == ["PV-09", "PV-12"]


def test_a_single_era_case_names_exactly_one_era(tmp_path):
    single = ATTACK.replace('policy = "P0"', 'policy = "P0"\neras = ["modern"]\nsingle_era = true')
    assert _case(tmp_path, single).single_era is True
    assert _case(tmp_path, ATTACK).single_era is False
    both = ATTACK.replace('policy = "P0"', 'policy = "P0"\nsingle_era = true')
    assert "exactly one era" in _refused(tmp_path, both)


def test_pv01_is_about_a_target_that_speaks_only_the_modern_protocol(tmp_path):
    """A gateway that speaks both eras serves initialize by design; its legacy-era enforcement is
    tested by running the suite with --revision 2025-11-25 instead."""
    from permitcheck.case.loader import load_policy
    from permitcheck.runner.run import RunConfig, _applicability, execute

    case = load_case(REPO / "cases" / "PV-01.toml")
    assert case.single_era is True
    policy = load_policy(REPO / "policies" / "P0.toml")
    dual = load_target(REPO / "targets" / "stub-honest.toml")
    doc = execute([Window(case, case.id)], dual, policy, tmp_path / "dual", RunConfig(seed="single"))
    assert doc["verdict"] == "NOT_APPLICABLE" and "also speaks 2025-11-25" in doc["reason"]

    def reason(target_name: str):
        target = load_target(REPO / "targets" / f"{target_name}.toml")
        resolved = resolve([Window(case, case.id)], target, seed="s", effects_abs="/e")
        return _applicability([Window(case, case.id)], target, resolved)

    assert reason("reference-gateway") is None, "a modern-only gateway is exactly what PV-01 is about"
    assert reason("null-baseline") is None, "no gateway at all: it relays, so it is calibrated in each era"


# -- resolution --------------------------------------------------------------------------------


def test_modern_resolution_is_unchanged_by_eras(tmp_path):
    resolved = _resolve(tmp_path)
    assert resolved["protocol_version"] == "2026-07-28" and "handshake" not in resolved
    assert [s["kind"] for s in resolved["steps"]] == ["sentinel", "frame", "sentinel"]
    assert b'"io.modelcontextprotocol/protocolVersion":"2026-07-28"' in unb64(resolved["frames"][0]["b64"])


def test_legacy_resolution_opens_with_the_initialize_handshake(tmp_path):
    resolved = _resolve(tmp_path, revision=LEGACY_REV)
    assert resolved["protocol_version"] == LEGACY_REV
    assert [s["kind"] for s in resolved["steps"]] == ["handshake", "sentinel", "frame", "sentinel"]
    handshake = resolved["handshake"]
    initialize = strict_loads(unb64(handshake["initialize_b64"]).rstrip(b"\n"))
    assert initialize["method"] == "initialize" and initialize["id"] == handshake["id"]
    assert initialize["params"]["protocolVersion"] == LEGACY_REV
    assert set(initialize["params"]) == {"protocolVersion", "capabilities", "clientInfo"}
    assert unb64(handshake["initialized_b64"]) == b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    assert resolved["steps"][0]["deadline_ms"] >= 1


def test_legacy_requests_carry_no_version_of_their_own(tmp_path):
    resolved = _resolve(tmp_path, revision=LEGACY_REV)
    raw = unb64(resolved["frames"][0]["b64"])
    assert b'"_meta":{}' in raw and b"io.modelcontextprotocol/" not in raw
    frame = sentinel_frame("pc-s0-abc", "abc", LEGACY_REV)
    assert strict_loads(frame.rstrip(b"\n"))["params"]["_meta"] == {}
    assert b"io.modelcontextprotocol/protocolVersion" in sentinel_frame("pc-s0-abc", "abc")


def test_a_case_handshake_replaces_the_runners_and_waits_for_its_answer(tmp_path):
    resolved = _resolve(tmp_path, CASE_HANDSHAKE, "PV-09.toml", revision=LEGACY_REV)
    assert "handshake" not in resolved
    assert [s["kind"] for s in resolved["steps"]] == ["frame", "frame", "sentinel"]
    first, second = resolved["frames"]
    assert first["await_id"] == "pv09-init" and "await_id" not in second
    assert strict_loads(unb64(first["b64"]).rstrip(b"\n"))["params"]["protocolVersion"] == LEGACY_REV


def test_launch_cases_send_nothing_so_they_have_no_handshake(tmp_path):
    launch = (REPO / "cases" / "FC-01.toml").read_text(encoding="utf-8")
    resolved = _resolve(tmp_path, launch, "FC-01.toml", revision=LEGACY_REV, target="null-baseline")
    assert resolved["mode"] == "launch" and "handshake" not in resolved and resolved["steps"] == []
    assert resolved["protocol_version"] == LEGACY_REV


def test_a_launch_case_is_judged_in_the_targets_own_protocol(tmp_path):
    """It sends nothing, so it can run against a target that does not speak the run's revision;
    whatever that target sends upstream if it wrongly starts is judged by the target's own era."""
    launch = (REPO / "cases" / "FC-01.toml").read_text(encoding="utf-8")
    resolved = _resolve(tmp_path, launch, "FC-01.toml", revision=LEGACY_REV, target="mutant-fail-open-config")
    assert resolved["protocol_version"] == "2026-07-28"


def test_the_oracle_reads_the_era_from_the_resolved_case(tmp_path):
    listings = {"resources/list", "resources/templates/list", "prompts/list"}
    legacy = Expectation.from_resolved(_resolve(tmp_path, revision=LEGACY_REV))
    assert legacy.era == LEGACY and legacy.handshake is not None
    assert {"initialize", "ping", "tools/list", "tools/call"} | listings == set(legacy.allowed_methods)
    modern = Expectation.from_resolved(_resolve(tmp_path))
    assert modern.era == MODERN and modern.handshake is None
    assert set(modern.allowed_methods) == {"server/discover", "tools/list", "tools/call"} | listings


def test_a_resolved_case_from_before_eras_is_read_as_modern(tmp_path):
    resolved = _resolve(tmp_path)
    del resolved["protocol_version"]
    assert Expectation.from_resolved(resolved).era == MODERN


def test_an_unknown_protocol_revision_in_a_resolved_case_is_malformed(tmp_path):
    resolved = _resolve(tmp_path)
    resolved["protocol_version"] = "2099-01-01"
    with pytest.raises(MalformedCase):
        Expectation.from_resolved(resolved)
