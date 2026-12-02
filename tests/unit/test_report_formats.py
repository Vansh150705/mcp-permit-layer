"""`permit-check report`: every output format, rendered from stored run documents.

These tests need no process tree: they render the committed example run
(`examples/`), DD-01 FAIL and DD-01c PASS against the lying demonstration
gateway, or hand-written summaries.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from permitcheck.cli import main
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
