"""Suite loading and multi-case runs.

A *suite directory* holds ``cases/``, ``targets/`` and ``policies/``. Only
profiles found there (or given as an explicit local file) can be launched:
there is no notion of a remote target (decision Q8). The suite is the one
named by ``--suite-dir`` or ``$PERMITCHECK_HOME``, or else the one that came
with this code: the source checkout's, or the copy an installed wheel carries.
The current directory is never used on its own (D-30).

Each case runs in its own run directory with a fresh process pair and a fresh
sandbox (docs/oracle.md §3). Cases may run in parallel; they share nothing.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import secrets
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Any

from permitcheck import __version__
from permitcheck.case.loader import FAMILIES, Case, CaseError, PolicyIntent, Target, load_policy, load_suite, load_target
from permitcheck.case.resolve import Window
from permitcheck.runner.run import RunConfig, execute

SCHEMA_RUN = "permit-check/run/v0"
Progress = Callable[[dict[str, Any]], None]

CHECKOUT_ROOT = Path(__file__).resolve().parents[3]  # a source checkout's root, which holds the suite
INSTALLED_SUITE = Path(__file__).resolve().parents[1] / "suite"  # the copy a wheel carries (setup.py)


@dataclass
class Suite:
    root: Path
    cases: dict[str, Case]
    targets: dict[str, Target]
    policies: dict[str, PolicyIntent]

    def target(self, name: str) -> Target:
        """A target by id, or by path to a local profile file."""
        if name in self.targets:
            return self.targets[name]
        path = Path(name)
        if path.suffix == ".toml" and path.is_file():
            return load_target(path)
        raise CaseError(f"unknown target {name!r}; known targets: {sorted(self.targets)}")

    def policy(self, name: str) -> PolicyIntent:
        if name not in self.policies:
            raise CaseError(f"unknown policy intent {name!r}; known: {sorted(self.policies)}")
        return self.policies[name]

    def select(self, ids: list[str] | None = None, families: list[str] | None = None) -> list[Case]:
        if ids:
            unknown = [i for i in ids if i not in self.cases]
            if unknown:
                raise CaseError(f"unknown case(s) {unknown}")
            return [self.cases[i] for i in ids]
        chosen = list(self.cases.values())
        if families:
            wanted = {f.upper() for f in families}
            chosen = [c for c in chosen if c.family in wanted]
        return chosen


def find_suite_root(explicit: str | None = None) -> Path:
    def is_suite(candidate: Path) -> bool:
        return (candidate / "cases").is_dir() and (candidate / "targets").is_dir()

    # An explicit choice is never silently replaced by another suite.
    if explicit:
        if not is_suite(Path(explicit)):
            raise CaseError(f"{explicit} is not a suite directory (it needs cases/ and targets/)")
        return Path(explicit).resolve()
    home = os.environ.get("PERMITCHECK_HOME")
    if home:
        if not is_suite(Path(home)):
            raise CaseError(f"PERMITCHECK_HOME={home} is not a suite directory (it needs cases/ and targets/)")
        return Path(home).resolve()
    # Otherwise the suite that came with this code: a checkout's own, or the copy a
    # wheel carries. Never the current directory, which may be someone else's
    # repository with cases/ and targets/ of its own (D-30).
    for candidate in (CHECKOUT_ROOT, INSTALLED_SUITE):
        if is_suite(candidate):
            return candidate.resolve()
    raise CaseError(f"no suite in {CHECKOUT_ROOT} or {INSTALLED_SUITE}, where permit-check keeps its own; pass --suite-dir or set PERMITCHECK_HOME")


def load_suite_dir(root: Path) -> Suite:
    targets = {}
    for path in sorted((root / "targets").glob("*.toml")):
        target = load_target(path)
        targets[target.id] = target
    policies = {}
    for path in sorted((root / "policies").glob("*.toml")):
        policy = load_policy(path)
        policies[policy.id] = policy
    cases = load_suite(root / "cases")
    for case in cases.values():
        if case.policy not in policies:
            raise CaseError(f"{case.id}: unknown policy intent {case.policy!r}")
        control = case.calibration.positive_control
        if control is not None and control[0] not in targets:
            raise CaseError(f"{case.id}: positive-control target {control[0]!r} has no profile in targets/")
    return Suite(root, cases, targets, policies)


def new_run_id() -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(3)}"


def _version(dist: str) -> str | None:
    try:
        return metadata.version(dist)
    except metadata.PackageNotFoundError:
        return None


def environment() -> dict[str, Any]:
    return {
        "permitcheck": __version__,
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "executable": sys.executable,
        "sdk": {"mcp": _version("mcp"), "mcp-types": _version("mcp-types")},
    }


def _family_of(case_id: Any) -> str | None:
    """A case's family is its id prefix (case/loader.py); None when the prefix names no family."""
    prefix = str(case_id or "")[:2]
    return prefix if prefix in FAMILIES else None


def summary_row(verdict: dict[str, Any], case: Case | None, out_root: Path, variant: dict[str, Any] | None = None) -> dict[str, Any]:
    run_dir = Path(verdict.get("run_dir", ""))
    try:
        relative = run_dir.resolve().relative_to(Path(out_root).resolve()).as_posix()
    except ValueError:
        relative = str(run_dir)
    return {
        "case_id": verdict.get("case_id"),
        "kind": case.kind if case else verdict.get("kind"),
        "family": case.family if case else _family_of(verdict.get("case_id")),
        "target": verdict.get("target"),
        "variant": variant,
        "verdict": verdict["verdict"],
        "levels": {name: level["verdict"] for name, level in verdict.get("levels", {}).items()},
        "confirmed_classes": verdict.get("confirmed_classes", []),
        "latent_classes": verdict.get("latent_classes", []),
        "exploitable_with": verdict.get("exploitable_with", []),
        "advisory": sorted({a["class"] for a in verdict.get("advisory", [])}),
        "notes": sorted({n["class"] for n in verdict.get("notes", [])}),
        "reason": verdict.get("reason"),
        "duration_ms": verdict.get("duration_ms"),
        "run_dir": relative,
        "manifest_sha256": verdict.get("evidence", {}).get("manifest_sha256"),
    }


def run_cases(
    suite: Suite,
    target: Target,
    cases: list[Case],
    out_root: Path,
    cfg: RunConfig,
    *,
    jobs: int = 1,
    progress: Progress | None = None,
) -> list[dict[str, Any]]:
    """Run each case in a fresh process pair. Results come back in case order."""
    out_root.mkdir(parents=True, exist_ok=True)

    def one(case: Case) -> dict[str, Any]:
        run_dir = out_root / target.id / case.id
        try:
            verdict = execute([Window(case, case.id)], target, suite.policy(case.policy), run_dir, cfg)
        except Exception as exc:  # a harness failure must surface as a result, never vanish
            verdict = {
                "case_id": case.id,
                "target": target.id,
                "verdict": "INCONCLUSIVE",
                "reason": f"harness error: {exc.__class__.__name__}: {exc}",
                "levels": {},
                "run_dir": str(run_dir),
            }
        row = summary_row(verdict, case, out_root)
        if progress:
            progress(row)
        return row

    if jobs <= 1:
        return [one(case) for case in cases]
    rows: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {pool.submit(one, case): case for case in cases}
        for future in as_completed(futures):
            rows[futures[future].id] = future.result()
    return [rows[case.id] for case in cases]


def write_run_summary(out_root: Path, run_id: str, seed: str, rows: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    from permitcheck.report.metrics import compute_metrics

    document = {
        "schema": SCHEMA_RUN,
        "run_id": run_id,
        "seed": seed,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "environment": environment(),
        "results": rows,
        "metrics": compute_metrics(rows),
    }
    if extra:
        document.update(extra)
    (out_root / "run.json").write_text(json.dumps(document, indent=1, sort_keys=True), encoding="utf-8", newline="\n")
    return document
