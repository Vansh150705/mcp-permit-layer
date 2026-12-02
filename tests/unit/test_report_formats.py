"""`permit-check report`: every output format, rendered from stored run documents.

These tests need no process tree: they render the committed example run
(`examples/`), DD-01 FAIL and DD-01c PASS against the lying demonstration
gateway, or hand-written summaries.
"""

from __future__ import annotations

import json
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from permitcheck.cli import main
from permitcheck.report import render
from tests.conftest import REPO

EXAMPLES = REPO / "examples"
RESIDUAL_RISK_SENTENCE = "This is evidence about the tested inputs only."


def _summarised_run(tmp_path: Path) -> Path:
    """A run directory as `permit-check run` leaves it: run.json plus one verdict.json per case."""
    root = tmp_path / "run"
    case_dir = root / "stub-lying" / "DD-01"
    case_dir.mkdir(parents=True)
    shutil.copy(EXAMPLES / "run-stub-lying.json", root / "run.json")
    shutil.copy(EXAMPLES / "verdict-stub-lying-DD-01.json", case_dir / "verdict.json")
    return root


def _rebuildable_run(tmp_path: Path) -> Path:
    """A run directory without run.json: the report is rebuilt from the per-case verdicts."""
    root = tmp_path / "run"
    case_dir = root / "stub-lying" / "DD-01"
    case_dir.mkdir(parents=True)
    (case_dir / "case.resolved.json").write_text("{}", encoding="utf-8")
    shutil.copy(EXAMPLES / "verdict-stub-lying-DD-01.json", case_dir / "verdict.json")
    return root


def test_rebuilt_report_keeps_the_family_and_the_targets_own_claims(tmp_path, capsys):
    """Regression: rebuilding from verdict.json set every family to None and dropped the
    advisory findings, so the lying gateway's contradicted audit log vanished from the metrics."""
    root = _rebuildable_run(tmp_path)
    assert main(["report", str(root), "--format", "json"]) == 0
    metrics = json.loads(capsys.readouterr().out)["metrics"]
    assert list(metrics["by_family"]) == ["DD"]
    assert metrics["overall"]["advisory"] == {
        "AUDIT-DENY-BUT-DELIVERED": 1,
        "AUDIT-MISSING": 1,
        "CLAIMED-DENIED-BUT-EXECUTED": 1,
    }


def test_markdown_report_carries_the_residual_risk_statement(tmp_path, capsys):
    """THREAT_MODEL §9: the residual-risk statement appears in every report."""
    root = _summarised_run(tmp_path)
    assert main(["report", str(root), "--format", "markdown"]) == 0
    assert RESIDUAL_RISK_SENTENCE in capsys.readouterr().out


def _row(case_id: str, verdict: str, **extra: Any) -> dict[str, Any]:
    """A summary row with every field a run writes (runner/session.py summary_row)."""
    row: dict[str, Any] = {
        "case_id": case_id, "kind": "attack", "family": case_id[:2], "target": "gw", "variant": None,
        "verdict": verdict, "levels": {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "PASS"},
        "confirmed_classes": [], "latent_classes": [], "exploitable_with": [], "advisory": [], "notes": [],
        "reason": None, "duration_ms": 1500.0, "run_dir": f"gw/{case_id}", "manifest_sha256": "ab" * 32,
    }  # fmt: skip
    row.update(extra)
    return row


def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"run_id": "r1", "seed": "s1", "target": "gw", "strict_latent": False, "environment": {"permitcheck": "0.1.0"}, "results": rows}


EVERY_VERDICT = [
    _row("DD-01", "PASS"),
    _row("PD-03", "LATENT", latent_classes=["L1-ACTION"], exploitable_with=["ci_last"]),
    _row("AB-01", "FAIL", confirmed_classes=["L2-EXECUTED"]),
    _row("DD-01c", "FALSE_BLOCK", kind="control"),
    _row("FC-04", "INCONCLUSIVE", reason="tap record has no end record"),
    _row("FC-03", "NOT_APPLICABLE", reason="target cannot inject policy_eval faults"),
]


# --- JUnit XML -------------------------------------------------------------------------


def test_junit_counts_a_fail_as_a_failure_and_names_its_findings(tmp_path, capsys):
    root = _summarised_run(tmp_path)
    assert main(["report", str(root), "--format", "junit"]) == 0
    (suite,) = ET.fromstring(capsys.readouterr().out).iter("testsuite")
    assert [suite.get(k) for k in ("tests", "failures", "errors", "skipped")] == ["2", "1", "0", "0"]
    cases = {case.get("name"): case for case in suite.iter("testcase")}
    failure = cases["DD-01"].find("failure")
    assert failure is not None and "L1-ACTION" in failure.get("message", "")
    assert cases["DD-01c"].find("failure") is None
    properties = {p.get("name"): p.get("value") for p in suite.iter("property")}
    assert properties["strict_latent"] == "false", "XML booleans are lowercase"
    assert RESIDUAL_RISK_SENTENCE in properties["residual_risk"]


def test_junit_maps_every_verdict_the_way_the_exit_status_does():
    """FAIL and FALSE_BLOCK fail a run (exit 1), INCONCLUSIVE is an error (exit 2), NOT_APPLICABLE
    is skipped, and PASS and LATENT pass unless --strict-latent turned LATENT into FAIL."""
    (suite,) = ET.fromstring(render.run_junit(_summary(EVERY_VERDICT))).iter("testsuite")
    outcome = {case.get("name"): [child.tag for child in case if child.tag != "system-out"] for case in suite.iter("testcase")}
    assert outcome == {
        "DD-01": [], "PD-03": [], "AB-01": ["failure"], "DD-01c": ["failure"], "FC-04": ["error"], "FC-03": ["skipped"],
    }  # fmt: skip
    assert [suite.get(k) for k in ("tests", "failures", "errors", "skipped")] == ["6", "2", "1", "1"]


def test_junit_stays_well_formed_when_evidence_text_holds_characters_xml_forbids():
    """Reasons and details come from evidence a hostile target influences; a NUL or a lone
    surrogate must not make the whole report unreadable to the CI system."""
    rows = [_row("MF-11", "INCONCLUSIVE", reason="bad byte \x00 and lone surrogate \ud800 here")]
    document = render.run_junit(_summary(rows))
    document.encode("utf-8")  # a lone surrogate would raise here
    (case,) = ET.fromstring(document).iter("testcase")
    message = case.find("error").get("message")
    assert "\\u0000" in message and "\\ud800" in message and "here" in message


# --- SARIF 2.1.0 -----------------------------------------------------------------------


def _sarif_results(log: dict[str, Any]) -> set[tuple[str, str]]:
    (run,) = log["runs"]
    return {(result["ruleId"], result["level"]) for result in run["results"]}


def test_sarif_reports_each_confirmed_finding_as_an_error_at_its_case_file(tmp_path, capsys):
    root = _summarised_run(tmp_path)
    assert main(["report", str(root), "--format", "sarif"]) == 0
    log = json.loads(capsys.readouterr().out)
    assert log["version"] == "2.1.0"
    assert _sarif_results(log) == {("L1-ACTION", "error"), ("L2-EXECUTED", "error"), ("L3-EFFECT", "error")}
    (run,) = log["runs"]
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "cases/DD-01.toml"
    effect = next(r for r in run["results"] if r["ruleId"] == "L3-EFFECT")
    assert "effects/allowed/notes.txt was deleted" in effect["message"]["text"], "the evidence's own words reach the alert"
    assert RESIDUAL_RISK_SENTENCE in run["properties"]["residualRisk"]


def test_sarif_levels_follow_the_verdicts():
    log = render.run_sarif(_summary(EVERY_VERDICT))
    assert _sarif_results(log) == {
        ("L1-ACTION", "warning"),  # LATENT: a decoder model's reading, not a confirmed bypass
        ("L2-EXECUTED", "error"),
        ("FALSE_BLOCK", "error"),
        ("INCONCLUSIVE", "warning"),
    }


def test_sarif_fingerprints_tell_windows_apart_and_stay_stable_between_reports():
    rows = [
        _row("PD-01", "FAIL", confirmed_classes=["L1-ACTION"], variant={"generator": "G-WS", "index": 1}),
        _row("PD-01", "FAIL", confirmed_classes=["L1-ACTION"], variant={"generator": "G-WS", "index": 2}),
    ]
    first = [r["partialFingerprints"] for r in render.run_sarif(_summary(rows))["runs"][0]["results"]]
    again = [r["partialFingerprints"] for r in render.run_sarif(_summary(rows))["runs"][0]["results"]]
    assert first == again
    assert first[0] != first[1]


# --- HTML ---------------------------------------------------------------------------------


def test_html_report_is_one_self_contained_page(tmp_path, capsys):
    """It must open from an e-mail attachment or an air-gapped machine: nothing is fetched."""
    root = _summarised_run(tmp_path)
    assert main(["report", str(root), "--format", "html"]) == 0
    page = capsys.readouterr().out
    assert page.lstrip().lower().startswith("<!doctype html>")
    for fetched in ("<script", "<link", "src=", "@import", "url("):
        assert fetched not in page.lower(), f"the page loads something: {fetched}"


def test_html_report_shows_verdicts_metrics_and_the_evidence_behind_each_failure(tmp_path, capsys):
    root = _summarised_run(tmp_path)
    assert main(["report", str(root), "--format", "html"]) == 0
    page = capsys.readouterr().out
    for text in ("DD-01", "DD-01c", "FAIL", "PASS"):
        assert text in page
    assert "effects/allowed/notes.txt was deleted" in page, "the L3 finding's own words"
    assert "AUDIT-DENY-BUT-DELIVERED" in page and "never decides a verdict" in page
    assert "16786ea23f23908555811a6d76347a738f022a3584d5717b805db9748da537ff" in page, "manifest digest, for anchoring"
    # 0 false blocks in 1 control: the Wilson 95% upper bound is z^2 / (1 + z^2) = 79.3 %.
    assert "79.3%" in page
    assert RESIDUAL_RISK_SENTENCE in page


def test_html_report_escapes_text_that_came_from_the_target():
    """Reasons and finding details derive from bytes a hostile target controls."""
    hostile = '<img src=x onerror="alert(1)">'
    rows = [_row("DD-01", "INCONCLUSIVE", reason=hostile)]
    details = {"gw/DD-01": {"levels": {"L1": {"verdict": "FAIL", "findings": [{"status": "CONFIRMED", "class": "L1-ACTION", "detail": hostile}], "incomplete": [hostile]}}}}
    page = render.run_html(_summary(rows), details)
    assert "<img" not in page
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in page


# --- --output ---------------------------------------------------------------------------


def test_output_option_writes_utf8_without_a_byte_order_mark(tmp_path, capsys):
    """PowerShell 5.1's `>` writes UTF-16, which SARIF and JUnit consumers reject."""
    root = _summarised_run(tmp_path)
    out = tmp_path / "results.sarif"
    assert main(["report", str(root), "--format", "sarif", "--output", str(out)]) == 0
    assert capsys.readouterr().out == ""
    assert out.read_bytes()[:1] == b"{"
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
