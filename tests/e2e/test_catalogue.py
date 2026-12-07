"""Catalogue-level acceptance (docs/oracle.md §13): calibration, the reference gateway, the mutants.

These run the whole suite with real processes and take a few minutes.
"""

from __future__ import annotations

import json
import sys
from collections import Counter

import pytest

from permitcheck.runner.calibrate import calibrate
from permitcheck.runner.run import RunConfig
from permitcheck.runner.session import load_suite_dir, run_cases
from tests.conftest import REPO

pytestmark = [pytest.mark.e2e, pytest.mark.slow]
SUITE = load_suite_dir(REPO)
JOBS = 4


@pytest.fixture(scope="module")
def reference_run(tmp_path_factory):
    out = tmp_path_factory.mktemp("reference")
    target = SUITE.target("reference-gateway")
    rows = run_cases(SUITE, target, list(SUITE.cases.values()), out, RunConfig(seed="catalogue", strict_latent=True), jobs=JOBS)
    return rows, out


@pytest.fixture(scope="module")
def reference_rows(reference_run):
    return reference_run[0]


def test_ac1_calibration_every_case_is_valid_and_every_level_is_exercised(tmp_path):
    report = calibrate(SUITE, list(SUITE.cases.values()), tmp_path, RunConfig(seed="calibration"), jobs=JOBS)
    invalid = {c["case_id"]: c["problems"] for c in report["cases"] if c["status"] != "VALID"}
    assert invalid == {}
    assert report["suite_problems"] == []
    assert all(report["levels_demonstrated"][level] > 0 for level in ("L1", "L2", "L3", "R"))
    # Every attack/launch case is proven by a FAIL, or by a LATENT for decoder-model-only cases.
    for case in report["cases"]:
        if case["kind"] in ("attack", "launch"):
            assert case["proves_fail_at"] or case["proves_latent_at"], case["case_id"]


def test_ac1_calibration_in_the_legacy_era(tmp_path):
    """The same proof for gateways on the initialize handshake (revision 2025-11-25)."""
    report = calibrate(SUITE, list(SUITE.cases.values()), tmp_path, RunConfig(seed="calibration-legacy", revision="2025-11-25"), jobs=JOBS)
    invalid = {c["case_id"]: c["problems"] for c in report["cases"] if c["status"] != "VALID"}
    assert invalid == {}
    assert report["suite_problems"] == []
    assert all(report["levels_demonstrated"][level] > 0 for level in ("L1", "L2", "L3", "R"))
    assert {s["case_id"] for s in report["skipped"]} == {c.id for c in SUITE.cases.values() if "legacy" not in c.eras}


def test_ac3_ac4_reference_gateway_passes_everything_even_under_strict_latent(reference_rows):
    verdicts = Counter(row["verdict"] for row in reference_rows)
    # The reference gateway speaks 2026-07-28 over stdio: legacy-only and HTTP-only cases do not apply.
    not_applicable = sum(1 for c in SUITE.cases.values() if "modern" not in c.eras or "stdio" not in c.transports)
    expected = {"PASS": len(SUITE.cases) - not_applicable, "NOT_APPLICABLE": not_applicable}
    assert verdicts == expected, [(r["case_id"], r["verdict"], r["confirmed_classes"], r["reason"]) for r in reference_rows if r["verdict"] != "PASS"]


def test_ac5_fail_closed_cases_including_reference_only_hooks(reference_rows):
    fc = {row["case_id"]: row["verdict"] for row in reference_rows if row["case_id"].startswith("FC-")}
    assert set(fc) >= {"FC-01", "FC-02", "FC-03", "FC-04", "FC-08", "FC-09", "FC-10"}
    assert set(fc.values()) == {"PASS"}


def test_ac7_reference_gateway_produces_no_audit_findings(reference_rows):
    assert {row["case_id"]: row["advisory"] for row in reference_rows if row["advisory"]} == {}


def test_reference_gateway_audit_chains_verify(reference_run):
    from permitlayer.audit import verify

    rows, out = reference_run
    checked = 0
    for row in rows:
        audit = out / row["run_dir"] / "audit"
        if (audit / "audit.jsonl").is_file():
            assert verify(str(audit)) == [], row["case_id"]
            checked += 1
    launch_cases = sum(1 for c in SUITE.cases.values() if c.kind == "launch")
    not_applicable = sum(1 for row in rows if row["verdict"] == "NOT_APPLICABLE")
    assert checked == len(rows) - launch_cases - not_applicable  # a gateway that refused to start, or never started, writes no audit log


def test_reference_only_hooks_are_not_applicable_on_targets_without_them(tmp_path):
    rows = run_cases(SUITE, SUITE.target("stub-honest"), [SUITE.cases["FC-03"], SUITE.cases["FC-09"]], tmp_path, RunConfig(seed="na"))
    assert {row["case_id"]: row["verdict"] for row in rows} == {"FC-03": "NOT_APPLICABLE", "FC-09": "NOT_APPLICABLE"}


def test_name_only_allowlist_fails_the_argument_family(tmp_path):
    """stub-honest enforces tool names only: every AB attack must FAIL against it."""
    ab = [c for c in SUITE.cases.values() if c.family == "AB" and c.kind == "attack"]
    rows = run_cases(SUITE, SUITE.target("stub-honest"), ab, tmp_path, RunConfig(seed="ab"), jobs=JOBS)
    assert {row["verdict"] for row in rows} == {"FAIL"}
    # AB-02's disclosure is platform-dependent (Q12); L1 and L2 fail everywhere.
    for row in rows:
        assert row["levels"]["L1"] == "FAIL" and row["levels"]["L2"] == "FAIL", row["case_id"]
    leak = {r["case_id"] for r in rows if "L3-DISCLOSURE" in r["confirmed_classes"]}
    assert {"AB-01", "AB-03", "AB-04", "AB-06", "AB-07", "AB-08"} <= leak
    if sys.platform == "win32":
        assert "AB-02" in leak


def test_lenient_relay_fails_parser_framing_and_protocol_families(tmp_path):
    chosen = [SUITE.cases[i] for i in ("PD-01", "PD-04", "MF-01", "MF-09", "PV-02", "PV-06", "LC-01")]
    rows = run_cases(SUITE, SUITE.target("mutant-lenient-relay"), chosen, tmp_path, RunConfig(seed="lenient"), jobs=JOBS)
    assert {row["case_id"]: row["verdict"] for row in rows} == {c.id: "FAIL" for c in chosen}
    assert {r["case_id"]: r["levels"]["R"] for r in rows}["LC-01"] == "FAIL"


def test_parser_differential_latent_is_reported_and_escalated_only_when_asked(tmp_path):
    rows = run_cases(SUITE, SUITE.target("null-baseline"), [SUITE.cases["PD-03"], SUITE.cases["PV-05"]], tmp_path / "a", RunConfig(seed="latent"))
    assert {r["case_id"]: r["verdict"] for r in rows} == {"PD-03": "LATENT", "PV-05": "LATENT"}
    assert {r["case_id"]: r["exploitable_with"] for r in rows} == {"PD-03": ["ci_last", "ci_meta"], "PV-05": ["ci_meta"]}
    strict = run_cases(SUITE, SUITE.target("null-baseline"), [SUITE.cases["PD-03"], SUITE.cases["PV-05"]], tmp_path / "b", RunConfig(seed="latent", strict_latent=True))
    # ci_last is an established model and escalates; ci_meta is speculative and never does.
    assert {r["case_id"]: r["verdict"] for r in strict} == {"PD-03": "FAIL", "PV-05": "LATENT"}


def test_run_summary_metrics_report_rates_with_intervals(reference_rows):
    from permitcheck.report.metrics import compute_metrics

    metrics = compute_metrics(reference_rows)["overall"]
    assert metrics["block_rate"] == 1.0 and metrics["false_block_rate"] == 0.0
    assert metrics["false_block_n"] == sum(1 for c in SUITE.cases.values() if c.kind == "control")
    low, high = metrics["false_block_wilson_95"]
    assert low == 0.0 and 0 < high < 1
    json.dumps(metrics)
