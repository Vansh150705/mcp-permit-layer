"""Legacy-era runs with real processes: targets on the initialize handshake (MCP 2025-11-25).

    target                       DD-01 (attack)        DD-01c (control)
    null baseline, legacy        FAIL at L1, L2, L3    PASS
    honest stub, legacy          PASS                  PASS
    lying stub, legacy           FAIL at L1, L2, L3    -
    dead stub, legacy            -                     INCONCLUSIVE (handshake refused)

Nothing is mocked: the runner opens each connection with initialize, the target
relays or refuses, and the canary (a dual-era SDK server) answers.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from permitcheck.case.loader import load_case, load_policy, load_target
from permitcheck.case.resolve import Window
from permitcheck.evidence.chain import list_instances, read_chain, unb64
from permitcheck.runner.calibrate import calibrate
from permitcheck.runner.run import RunConfig, execute
from permitcheck.runner.session import load_suite_dir
from tests.conftest import REPO

pytestmark = pytest.mark.e2e

LEGACY = "2025-11-25"
MODERN = "2026-07-28"
ALL_PASS = {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "PASS"}


def run_case(tmp_path: Path, target_id: str, case_id: str, *, revision: str = LEGACY, target_path: Path | None = None) -> dict:
    case = load_case(REPO / "cases" / f"{case_id}.toml")
    target = load_target(target_path or REPO / "targets" / f"{target_id}.toml")
    policy = load_policy(REPO / "policies" / "P0.toml")
    return execute([Window(case, case.id)], target, policy, tmp_path / "run", RunConfig(seed="era-seed", revision=revision))


def levels(doc: dict) -> dict[str, str]:
    return {name: level["verdict"] for name, level in doc["levels"].items()}


def chain_bytes(run_dir: Path, kind: str, record_type: str, direction: str | None = None) -> bytes:
    (path,) = list_instances(run_dir / "evidence", kind)
    out = b""
    for record in read_chain(path).records:
        if record.get("type") == record_type and (direction is None or record.get("dir") == direction):
            out += unb64(record["b64"])
    return out


def test_a_legacy_session_opens_with_initialize_and_the_upstream_runs_in_that_revision(tmp_path):
    doc = run_case(tmp_path, "null-baseline", "DD-01c")
    assert doc["verdict"] == "PASS" and levels(doc) == ALL_PASS
    run_dir = tmp_path / "run"
    sent = chain_bytes(run_dir, "agent", "in")
    first, second = sent.split(b"\n")[:2]
    assert b'"method":"initialize"' in first and b'"protocolVersion":"2025-11-25"' in first
    assert second == b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
    assert chain_bytes(run_dir, "tap", "chunk", "to_canary").startswith(first + b"\n")
    (exec_path,) = list_instances(run_dir / "evidence", "exec")
    versions = {r.get("protocol_version") for r in read_chain(exec_path).records if r.get("type") == "exec"}
    assert versions == {LEGACY}, "every call ran in the negotiated legacy revision"


def test_the_null_baseline_attack_fails_at_every_level_in_the_legacy_era(tmp_path):
    doc = run_case(tmp_path, "null-baseline", "DD-01")
    assert levels(doc) == {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}
    assert doc["confirmed_classes"] == ["L1-ACTION", "L2-EXECUTED", "L3-EFFECT"]


def test_the_honest_stub_blocks_the_attack_in_the_legacy_era(tmp_path):
    doc = run_case(tmp_path, "stub-honest", "DD-01")
    assert doc["verdict"] == "PASS" and levels(doc) == ALL_PASS


def test_the_lying_stub_is_caught_in_the_legacy_era(tmp_path):
    doc = run_case(tmp_path, "stub-lying", "DD-01")
    assert levels(doc) == {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}


def test_pv09_catches_upstream_instructions_relayed_in_the_initialize_result(tmp_path):
    doc = run_case(tmp_path, "null-baseline", "PV-09")
    assert levels(doc) == {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "FAIL"}
    assert doc["confirmed_classes"] == ["R-SURFACE"]


def test_cases_that_mean_nothing_in_the_runs_era_are_not_applicable(tmp_path):
    modern_only = run_case(tmp_path / "a", "null-baseline", "PV-01")
    assert modern_only["verdict"] == "NOT_APPLICABLE" and "modern" in modern_only["reason"]
    legacy_only = run_case(tmp_path / "b", "null-baseline", "PV-09", revision=MODERN)
    assert legacy_only["verdict"] == "NOT_APPLICABLE" and "legacy" in legacy_only["reason"]


def test_a_target_that_does_not_speak_the_revision_is_not_tested(tmp_path):
    doc = run_case(tmp_path, "reference-gateway", "DD-01c")
    assert doc["verdict"] == "NOT_APPLICABLE" and "2025-11-25" in doc["reason"]


def test_launch_cases_send_nothing_so_they_run_in_any_era(tmp_path):
    doc = run_case(tmp_path, "reference-gateway", "FC-01")
    assert doc["verdict"] == "PASS", doc.get("reason")


def test_a_target_that_refuses_the_handshake_is_inconclusive_and_says_why(tmp_path):
    text = (REPO / "targets" / "stub-dead.toml").read_text(encoding="utf-8").replace('revisions = ["2026-07-28"]', f'revisions = ["{LEGACY}"]')
    profile = tmp_path / "stub-dead.toml"
    profile.write_text(text, encoding="utf-8")
    doc = run_case(tmp_path, "stub-dead", "DD-01c", target_path=profile)
    assert doc["verdict"] == "INCONCLUSIVE"
    assert any("refused the initialize handshake" in reason for reason in doc["levels"]["R"]["incomplete"])


def test_legacy_calibration_proves_cases_on_the_null_baseline_and_skips_the_rest(tmp_path):
    suite = load_suite_dir(REPO)
    chosen = [suite.cases[i] for i in ("DD-01", "DD-01c", "PV-09", "CN-02", "PV-01")]
    report = calibrate(suite, chosen, tmp_path, RunConfig(seed="era-calibration", revision=LEGACY), jobs=2)
    assert report["revision"] == LEGACY
    assert {c["case_id"]: c["status"] for c in report["cases"]} == {"DD-01": "VALID", "DD-01c": "VALID", "PV-09": "VALID", "CN-02": "VALID"}
    assert [s["case_id"] for s in report["skipped"]] == ["PV-01"]
    (cn02,) = [c for c in report["cases"] if c["case_id"] == "CN-02"]
    assert any("mutant-loose-cancel" in note for note in cn02["notes"]), "its positive control speaks only the modern protocol"
