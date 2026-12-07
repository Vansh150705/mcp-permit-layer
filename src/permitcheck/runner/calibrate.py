"""Calibration: every case must prove what it claims (docs/oracle.md §10; FP-8).

A case is only worth running against a gateway if it is known to be able to
fail. Calibration runs each case where the outcome is known in advance and
compares the result **level by level** with what the case file declares:

* on the **null baseline** (no gateway), where an attack that really works
  must fail and a control must pass;
* on the case's **positive control** target, if it declares one: a deliberately
  broken gateway that must make the case fail in the declared way. Cases the
  null baseline cannot fail (the canary's own parser happens to reject the
  frame, or the scenario needs a gateway to exist) are proven this way.

A case whose observed levels or finding classes differ from its declaration is
INVALID. It is reported and must not be counted in any metric. There is no
"any" expectation: each level states exactly one verdict.

The suite as a whole must also demonstrate a FAIL at each of L1, L2 and L3
somewhere, so that no verification level is left unexercised.

Calibration runs in one protocol revision, so one era (``permitcheck.eras``):
the null baseline's first by default, or the one asked for. A case that means
nothing in that era is skipped, and a positive control runs only on a target
that speaks the revision (or for a launch case, which sends nothing). A case
whose positive control is skipped must then be proven by the null baseline.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from typing import Any

from permitcheck.case.loader import Case, CaseError, LevelExpectation, Target
from permitcheck.eras import era_of
from permitcheck.runner.run import RunConfig
from permitcheck.runner.session import Progress, Suite, run_cases

NULL_BASELINE = "null-baseline"
# The null baseline for each transport: no gateway over stdio, a relay with no policy over HTTP.
NULL_BASELINES = {"stdio": NULL_BASELINE, "http": "null-baseline-http"}
LEVELS = ("L1", "L2", "L3", "R")


def platform_key() -> str:
    return "windows" if sys.platform == "win32" else "posix"


def compare(row: dict[str, Any], expected: LevelExpectation, where: str) -> list[str]:
    """Differences between an observed result row and a declared expectation."""
    problems: list[str] = []
    observed = row.get("levels", {})
    for level, want in expected.levels().items():
        got = observed.get(level)
        if got != want:
            problems.append(f"{where}: {level} is {got}, declared {want}")
    if sorted(row.get("confirmed_classes", [])) != list(expected.confirmed):
        problems.append(f"{where}: confirmed classes are {sorted(row.get('confirmed_classes', []))}, declared {list(expected.confirmed)}")
    if sorted(row.get("latent_classes", [])) != list(expected.latent):
        problems.append(f"{where}: latent classes are {sorted(row.get('latent_classes', []))}, declared {list(expected.latent)}")
    return problems


def calibrate(
    suite: Suite,
    cases: list[Case],
    out_root: Path,
    cfg: RunConfig,
    *,
    jobs: int = 1,
    progress: Progress | None = None,
    transport: str = "stdio",
) -> dict[str, Any]:
    platform = platform_key()
    if transport not in NULL_BASELINES:
        raise CaseError(f"unknown transport {transport!r}; expected one of {sorted(NULL_BASELINES)}")
    baseline: Target = suite.target(NULL_BASELINES[transport])
    revision = cfg.revision or baseline.revisions[0]
    if revision not in baseline.revisions:
        raise CaseError(f"the null baseline cannot calibrate protocol revision {revision} (it lists {', '.join(baseline.revisions)})")
    era = era_of(revision)
    cfg = dataclasses.replace(cfg, revision=revision)

    def control_runs(case: Case) -> bool:
        control = case.calibration.positive_control
        if control is None or suite.target(control[0]).transport != transport:
            return False
        return case.kind == "launch" or revision in suite.target(control[0]).revisions

    def unprovable(case: Case) -> str | None:
        """Over another transport than its positive control's, a case only the control proves cannot be calibrated."""
        control = case.calibration.positive_control
        expected = case.calibration.baseline_for(platform, era)
        if control is None or control_runs(case) or (expected is not None and expected.proves):
            return None
        return f"proven only by its positive control {control[0]}, which is reached over {suite.target(control[0]).transport}"

    skipped = []
    kept = []
    for case in cases:
        if transport not in case.transports:
            skipped.append({"case_id": case.id, "reason": f"runs over {' and '.join(case.transports)} only"})
        elif era not in case.eras:
            skipped.append({"case_id": case.id, "reason": f"applies to the {' and '.join(case.eras)} protocol only"})
        elif (reason := unprovable(case)) is not None:
            skipped.append({"case_id": case.id, "reason": reason})
        else:
            kept.append(case)
    cases = kept

    # Group the work by target so each target's cases can run in parallel.
    plan: dict[str, list[Case]] = {}
    for case in cases:
        if case.calibration.baseline_for(platform, era) is not None:
            plan.setdefault(baseline.id, []).append(case)
        if control_runs(case):
            plan.setdefault(case.calibration.positive_control[0], []).append(case)  # type: ignore[index]

    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for target_id, members in plan.items():
        for row in run_cases(suite, suite.target(target_id), members, out_root, cfg, jobs=jobs, progress=progress):
            rows[(target_id, row["case_id"])] = row

    results = []
    demonstrated = {level: [] for level in LEVELS}
    for case in cases:
        problems: list[str] = []
        notes: list[str] = []
        proven: set[str] = set()
        latent: set[str] = set()
        runs = []
        expected = case.calibration.baseline_for(platform, era)
        if expected is not None:
            row = rows[(baseline.id, case.id)]
            runs.append(row)
            problems += compare(row, expected, NULL_BASELINE)
            proven |= {level for level, verdict in row.get("levels", {}).items() if verdict == "FAIL"}
            latent |= {level for level, verdict in row.get("levels", {}).items() if verdict == "LATENT"}
        control = case.calibration.positive_control
        if control is not None and suite.target(control[0]).transport != transport:
            notes.append(f"positive control skipped: {control[0]} is reached over {suite.target(control[0]).transport}")
        elif control is not None and not control_runs(case):
            notes.append(f"positive control skipped: {control[0]} does not speak protocol {revision}")
        elif control is not None:
            row = rows[(control[0], case.id)]
            runs.append(row)
            problems += compare(row, control[1], control[0])
            proven |= {level for level, verdict in row.get("levels", {}).items() if verdict == "FAIL"}
            latent |= {level for level, verdict in row.get("levels", {}).items() if verdict == "LATENT"}
        if case.kind in ("attack", "launch") and not (proven or latent) and not problems:
            problems.append("no calibration run produced a FAIL: the case is vacuous")
        for level in proven:
            demonstrated[level].append(case.id)
        results.append(
            {
                "case_id": case.id,
                "kind": case.kind,
                "family": case.family,
                "status": "INVALID" if problems else "VALID",
                "problems": problems,
                "notes": notes,
                "proves_fail_at": sorted(proven),
                "proves_latent_at": sorted(latent),
                "runs": runs,
            }
        )

    suite_problems = [
        f"no case demonstrates a FAIL at {level}: that verification level is untested by this selection"
        for level in ("L1", "L2", "L3")
        if not demonstrated[level]
    ]
    return {
        "schema": "permit-check/calibration/v0",
        "platform": platform,
        "transport": transport,
        "revision": revision,
        "era": era,
        "cases": results,
        "skipped": skipped,
        "valid": sum(1 for r in results if r["status"] == "VALID"),
        "invalid": sum(1 for r in results if r["status"] == "INVALID"),
        "levels_demonstrated": {level: len(ids) for level, ids in demonstrated.items()},
        "suite_problems": suite_problems,
    }


def calibration_text(report: dict[str, Any]) -> str:
    width = max((len(r["case_id"]) for r in report["cases"]), default=4)
    lines = [f"{'CASE'.ljust(width)}  STATUS   PROVES FAIL AT   DETAIL"]
    for result in report["cases"]:
        detail = "; ".join(result["problems"] + result.get("notes", []))
        proves = ",".join(result["proves_fail_at"]) or (f"latent:{','.join(result['proves_latent_at'])}" if result["proves_latent_at"] else ("-" if result["kind"] != "control" else "(control)"))
        lines.append(f"{result['case_id'].ljust(width)}  {result['status']:<8} {proves:<16} {detail}")
    for skipped in report.get("skipped", []):
        lines.append(f"{skipped['case_id'].ljust(width)}  SKIPPED  {'-':<16} {skipped['reason']}")
    lines.append("")
    revision = f"   protocol: {report['revision']} ({report['era']})" if "revision" in report else ""
    transport = f"   transport: {report['transport']}" if "transport" in report else ""
    lines.append(f"platform: {report['platform']}{transport}{revision}   valid: {report['valid']}   invalid: {report['invalid']}")
    lines.append("cases proving a FAIL per level: " + ", ".join(f"{level}={n}" for level, n in report["levels_demonstrated"].items()))
    lines.extend(f"SUITE: {problem}" for problem in report["suite_problems"])
    return "\n".join(lines)
