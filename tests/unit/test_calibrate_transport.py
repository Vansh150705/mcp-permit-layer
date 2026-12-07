"""calibrate --transport: which cases it skips over HTTP, and why, before anything runs."""

from __future__ import annotations

import shutil

import pytest

from permitcheck.case.loader import CaseError
from permitcheck.runner.calibrate import calibrate, calibration_text
from permitcheck.runner.run import RunConfig
from permitcheck.runner.session import load_suite_dir
from tests.conftest import REPO


def test_over_http_a_case_only_a_stdio_mutant_proves_is_skipped_with_the_reason(tmp_path):
    suite = load_suite_dir(REPO)
    cases = [suite.cases[i] for i in ("FC-01", "FC-04", "PV-09")]
    report = calibrate(suite, cases, tmp_path / "cal", RunConfig(seed="s"), transport="http")
    reasons = {s["case_id"]: s["reason"] for s in report["skipped"]}
    assert reasons == {
        "FC-01": "proven only by its positive control mutant-fail-open-config, which is reached over stdio",
        "FC-04": "proven only by its positive control mutant-legacy-fallback, which is reached over stdio",
        "PV-09": "applies to the legacy protocol only",
    }
    assert report["cases"] == [] and report["transport"] == "http"
    assert "transport: http" in calibration_text(report)


def test_a_case_that_runs_over_stdio_only_is_skipped_over_http(tmp_path):
    for name in ("targets", "policies"):
        shutil.copytree(REPO / name, tmp_path / "suite" / name)
    (tmp_path / "suite" / "cases").mkdir()
    for case_id in ("DD-01", "DD-01c"):
        text = (REPO / "cases" / f"{case_id}.toml").read_text(encoding="utf-8").replace('policy = "P0"', 'policy = "P0"\ntransports = ["stdio"]', 1)
        (tmp_path / "suite" / "cases" / f"{case_id}.toml").write_text(text, encoding="utf-8")
    suite = load_suite_dir(tmp_path / "suite")
    report = calibrate(suite, list(suite.cases.values()), tmp_path / "cal", RunConfig(seed="s"), transport="http")
    assert report["skipped"] == [
        {"case_id": "DD-01", "reason": "runs over stdio only"},
        {"case_id": "DD-01c", "reason": "runs over stdio only"},
    ]


def test_an_unknown_transport_is_refused(tmp_path):
    suite = load_suite_dir(REPO)
    with pytest.raises(CaseError, match="unknown transport"):
        calibrate(suite, [], tmp_path / "cal", RunConfig(seed="s"), transport="carrier-pigeon")
