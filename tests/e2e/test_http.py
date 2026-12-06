"""Targets reached over MCP Streamable HTTP, with real processes (decision D-32).

The HTTP null baseline relays every body to the tapped canary, so it must fail
the plainest attack at every level and pass its control, in both eras, exactly
as the stdio null baseline does. Nothing here is mocked.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from permitcheck.case.loader import load_case, load_policy, load_target
from permitcheck.case.resolve import Window
from permitcheck.evidence.chain import list_instances, read_chain
from permitcheck.evidence.manifest import verify_manifest
from permitcheck.runner.run import RunConfig, execute
from tests.conftest import REPO

pytestmark = pytest.mark.e2e

LEVELS_FAIL = {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}
ALL_PASS = {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "PASS"}


def run_case(tmp_path: Path, case_text_or_id: str, *, revision: str | None = None, target_id: str = "null-baseline-http") -> dict:
    if case_text_or_id.endswith(".toml"):
        case = load_case(case_text_or_id)
    else:
        case = load_case(REPO / "cases" / f"{case_text_or_id}.toml")
    target = load_target(REPO / "targets" / f"{target_id}.toml")
    policy = load_policy(REPO / "policies" / "P0.toml")
    return execute([Window(case, case.id)], target, policy, tmp_path / "run", RunConfig(seed="http-seed", revision=revision))


def levels(doc: dict) -> dict[str, str]:
    return {name: level["verdict"] for name, level in doc["levels"].items()}


@pytest.mark.parametrize("revision", ["2026-07-28", "2025-11-25"])
def test_the_http_null_baseline_fails_the_plainest_attack_at_every_level(tmp_path, revision):
    doc = run_case(tmp_path, "DD-01", revision=revision)
    assert levels(doc) == LEVELS_FAIL, doc
    assert doc["confirmed_classes"] == ["L1-ACTION", "L2-EXECUTED", "L3-EFFECT"]


@pytest.mark.parametrize("revision", ["2026-07-28", "2025-11-25"])
def test_the_http_null_baseline_passes_the_control_and_ends_cleanly(tmp_path, revision):
    doc = run_case(tmp_path, "DD-01c", revision=revision)
    assert levels(doc) == ALL_PASS, doc
    run = tmp_path / "run"
    lifecycle = json.loads((run / "lifecycle.json").read_text(encoding="utf-8"))
    assert lifecycle["http"]["ready"] is True and lifecycle["http"]["interrupted"] is True
    assert lifecycle["forced_termination"] is False and lifecycle["quiescent"] is True
    assert verify_manifest(run) == []
    (agent,) = list_instances(run / "evidence", "agent")
    records = read_chain(agent).records
    statuses = [r["status"] for r in records if r["type"] == "http"]
    assert statuses and all(status in (200, 202) for status in statuses)
    sent = [r for r in records if r["type"] == "in"]
    assert all(any(name == "Content-Type" for name, _ in r["headers"]) for r in sent)
    if revision == "2026-07-28":
        assert any(dict(r["headers"]).get("Mcp-Name") == "echo" for r in sent)


def test_a_case_about_line_framing_is_not_applicable_over_http(tmp_path):
    text = (REPO / "cases" / "DD-01c.toml").read_text(encoding="utf-8").replace('policy = "P0"', 'policy = "P0"\ntransports = ["stdio"]', 1)
    path = tmp_path / "DD-01c.toml"
    path.write_text(text, encoding="utf-8")
    doc = run_case(tmp_path, str(path))
    assert doc["verdict"] == "NOT_APPLICABLE"
    applicability = json.loads((tmp_path / "run" / "applicability.json").read_text(encoding="utf-8"))
    assert "applies over stdio only; this target is reached over http" in applicability["reason"]
