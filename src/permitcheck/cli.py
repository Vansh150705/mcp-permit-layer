"""permit-check: command-line interface.

Exit status
    0  every result is PASS (LATENT and NOT_APPLICABLE do not fail a run
       unless --strict-latent is given)
    1  at least one FAIL or FALSE_BLOCK; for `calibrate`, at least one INVALID case
    2  no failure, but at least one INCONCLUSIVE result, or nothing could be
       tested at all (every result NOT_APPLICABLE)
    3  usage or configuration error (bad case file, unknown target, ...)
    4  `verify` only: evidence integrity failure, or the stored verdict could
       not be reproduced from the evidence
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from permitcheck import __version__
from permitcheck.case.loader import CaseError
from permitcheck.evidence.manifest import manifest_digest, verify_manifest
from permitcheck.oracle.evaluate import RESIDUAL_RISK, evaluate
from permitcheck.report import render
from permitcheck.report.metrics import compute_metrics
from permitcheck.runner.calibrate import calibrate, calibration_text
from permitcheck.runner.run import RunConfig
from permitcheck.runner.session import find_suite_root, load_suite_dir, new_run_id, run_cases, summary_row, write_run_summary

EXIT_OK, EXIT_FAIL, EXIT_INCONCLUSIVE, EXIT_USAGE, EXIT_INTEGRITY = 0, 1, 2, 3, 4
DERIVED_KEYS = ("duration_ms", "run_dir")  # added by the runner; not part of the oracle's output


def exit_code(verdicts: list[str]) -> int:
    if any(v in ("FAIL", "FALSE_BLOCK") for v in verdicts):
        return EXIT_FAIL
    if "INCONCLUSIVE" in verdicts:
        return EXIT_INCONCLUSIVE
    if _nothing_tested(verdicts):
        return EXIT_INCONCLUSIVE  # no evidence was gathered, so there is nothing to pass
    return EXIT_OK


def _nothing_tested(verdicts: list[str]) -> bool:
    return bool(verdicts) and all(v == "NOT_APPLICABLE" for v in verdicts)


def _default_jobs() -> int:
    return max(1, min(4, (os.cpu_count() or 2) // 2))


def _progress(quiet: bool):
    def show(row: dict[str, Any]) -> None:
        if not quiet:
            sys.stderr.write(f"  {row['target']:<24} {row['case_id']:<10} {row['verdict']}\n")
            sys.stderr.flush()

    return show


def _config(args: argparse.Namespace, seed: str) -> RunConfig:
    return RunConfig(
        seed=seed,
        python=args.python,
        canary_python=args.canary_python,
        strict_latent=getattr(args, "strict_latent", False),
        revision=getattr(args, "revision", None),
    )


def _revision(args: argparse.Namespace, target: Any) -> str:
    """The protocol revision a run against *target* speaks; one its profile does not list is a usage error."""
    if args.revision is None:
        return target.revisions[0]
    if args.revision not in target.revisions:
        raise CaseError(
            f"{target.id} does not speak MCP protocol revision {args.revision}: its profile lists {', '.join(target.revisions)} "
            "([supports] revisions)"
        )
    return args.revision


def _out_root(args: argparse.Namespace, run_id: str) -> Path:
    return Path(args.out) if args.out else Path("runs") / run_id


def cmd_run(args: argparse.Namespace) -> int:
    suite = load_suite_dir(find_suite_root(args.suite_dir))
    target = suite.target(args.target)
    cases = suite.select(args.case, args.family)
    if not cases:
        raise CaseError("no cases selected")
    run_id, seed = new_run_id(), args.seed or secrets.token_hex(8)
    out_root = _out_root(args, run_id)
    if out_root.exists() and any(out_root.iterdir()):
        raise CaseError(f"output directory {out_root} is not empty; evidence is never overwritten")
    revision = _revision(args, target)
    cfg = _config(args, seed)
    if not args.json:
        sys.stderr.write(f"permit-check {__version__}: {len(cases)} case(s) against {target.id}, protocol {revision}, seed {seed}\n")

    rows = run_cases(suite, target, cases, out_root, cfg, jobs=args.jobs, progress=_progress(args.json or args.quiet))
    if args.variants:
        from permitcheck.runner.bulk import run_variants

        rows += run_variants(suite, target, cases, out_root, cfg, per_generator=args.variants, jobs=args.jobs, progress=_progress(args.json or args.quiet))
    summary = write_run_summary(out_root, run_id, seed, rows, {"target": target.id, "revision": revision, "strict_latent": cfg.strict_latent})
    if _nothing_tested([row["verdict"] for row in rows]):
        sys.stderr.write(f"permit-check: nothing was tested: every case is NOT_APPLICABLE for {target.id} (the reasons are in the results)\n")

    if args.json:
        print(render.to_json(summary))
    else:
        print(render.run_text(summary))
        print(f"\nevidence: {out_root.resolve()}")
        print(f"\n{RESIDUAL_RISK}")
    return exit_code([row["verdict"] for row in rows])


def _run_dirs(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if (path / "case.resolved.json").is_file():
            found.append(path)
        elif path.is_dir():
            found.extend(sorted(p.parent for p in path.rglob("case.resolved.json")))
        else:
            raise CaseError(f"{raw} is not a run directory")
    if not found:
        raise CaseError("no run directory found (a run directory contains case.resolved.json)")
    return found


def cmd_verify(args: argparse.Namespace) -> int:
    results = []
    for run_dir in _run_dirs(args.run_dir):
        problems = verify_manifest(run_dir)
        doc = evaluate(run_dir, strict_latent=args.strict_latent)
        stored: Any = None
        try:
            stored = json.loads((run_dir / "verdict.json").read_bytes())
            for key in DERIVED_KEYS:
                stored.pop(key, None)
        except (OSError, ValueError):
            pass
        reproduced = stored is not None and stored == doc
        if stored is not None and stored.get("strict_latent") != args.strict_latent:
            # Evaluated under a different latent mode than the stored verdict: compare what cannot differ.
            reproduced = all(stored.get(k) == doc.get(k) for k in ("confirmed_classes", "latent_classes", "preconditions"))
        results.append(
            {
                "run_dir": str(run_dir),
                "case_id": doc.get("case_id"),
                "target": doc.get("target"),
                "verdict": doc["verdict"],
                "stored_verdict": stored.get("verdict") if isinstance(stored, dict) else None,
                "reproduced": reproduced,
                "integrity_problems": problems,
                "manifest_sha256": manifest_digest(run_dir),
                "document": doc,
            }
        )

    bad = [r for r in results if r["integrity_problems"] or not r["reproduced"]]
    if args.json:
        print(render.to_json(results))
    else:
        for result in results:
            status = "OK" if result not in bad else "INTEGRITY FAILURE"
            print(f"[{status}] {result['run_dir']}")
            print(render.verdict_text(result["document"]))
            for problem in result["integrity_problems"]:
                print(f"  integrity: {problem}")
            if not result["reproduced"]:
                print(
                    "  the stored verdict document is not what the evidence yields now "
                    f"(stored: {result['stored_verdict']}, recomputed: {result['verdict']}; the level details above are the recomputed ones)"
                )
            print()
        print(f"{len(results)} run(s) verified, {len(bad)} with integrity problems")
    if bad:
        return EXIT_INTEGRITY
    return exit_code([r["verdict"] for r in results])


def cmd_calibrate(args: argparse.Namespace) -> int:
    suite = load_suite_dir(find_suite_root(args.suite_dir))
    cases = suite.select(args.case, args.family)
    run_id, seed = new_run_id(), args.seed or secrets.token_hex(8)
    out_root = _out_root(args, f"calibration-{run_id}")
    if out_root.exists() and any(out_root.iterdir()):
        raise CaseError(f"output directory {out_root} is not empty; evidence is never overwritten")
    report = calibrate(
        suite, cases, out_root, _config(args, seed), jobs=args.jobs, progress=_progress(args.json or args.quiet), transport=args.transport
    )
    report["seed"] = seed
    out_root.mkdir(parents=True, exist_ok=True)
    (out_root / "calibration.json").write_text(render.to_json(report), encoding="utf-8", newline="\n")
    if args.json:
        print(render.to_json(report))
    else:
        print(calibration_text(report))
        print(f"\nevidence: {out_root.resolve()}")
    return EXIT_FAIL if report["invalid"] or report["suite_problems"] else EXIT_OK


def cmd_report(args: argparse.Namespace) -> int:
    root = Path(args.run_root)
    summary_path = root / "run.json"
    if summary_path.is_file():
        summary = json.loads(summary_path.read_bytes())
    else:
        # No summary: rebuild one from the per-case verdicts found under the directory,
        # with the same rows a run writes (family, advisory and notes included).
        rows = []
        for run_dir in _run_dirs([args.run_root]):
            doc = json.loads((run_dir / "verdict.json").read_bytes())
            rows.append(summary_row({**doc, "run_dir": str(run_dir)}, None, root))
        summary = {"run_id": root.name, "seed": None, "environment": {}, "results": rows, "metrics": compute_metrics(rows)}
    details = _verdict_documents(root, summary.get("results", [])) if args.format in ("junit", "sarif", "html") else {}
    if args.format == "json":
        text = render.to_json(summary)
    elif args.format == "markdown":
        text = render.run_markdown(summary)
    elif args.format == "junit":
        text = render.run_junit(summary, details)
    elif args.format == "sarif":
        text = render.to_json(render.run_sarif(summary, details))
    elif args.format == "html":
        text = render.run_html(summary, details)
    else:
        text = f"{render.run_text(summary)}\n\n{RESIDUAL_RISK}"
    if args.output:
        # Written as UTF-8 with LF endings: a shell redirect may re-encode (PowerShell 5.1 writes UTF-16).
        Path(args.output).write_text(text.rstrip("\n") + "\n", encoding="utf-8", newline="\n")
        sys.stderr.write(f"permit-check: report written to {args.output}\n")
    else:
        print(text)
    return EXIT_OK


def _verdict_documents(root: Path, rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Each row's verdict.json, keyed by its run_dir, for the formats that quote the evidence.
    A missing or unreadable document is skipped; nothing outside the run root is read."""
    base = root.resolve()
    documents: dict[str, dict[str, Any]] = {}
    for row in rows:
        run_dir = row.get("run_dir")
        if not isinstance(run_dir, str) or not run_dir:
            continue
        path = (root / run_dir / "verdict.json").resolve()
        if not path.is_relative_to(base):
            continue
        try:
            document = json.loads(path.read_bytes())
        except (OSError, ValueError):
            continue
        if isinstance(document, dict):
            documents[run_dir] = document
    return documents


def cmd_list(args: argparse.Namespace) -> int:
    suite = load_suite_dir(find_suite_root(args.suite_dir))
    if args.what == "cases":
        for case in suite.cases.values():
            extra = f" variants={','.join(case.generators)}x{case.variant_count}" if case.generators else ""
            print(f"{case.id:<8} {case.kind:<12} {case.title}{extra}")
    elif args.what == "targets":
        for target in suite.targets.values():
            print(f"{target.id:<28} {target.transport:<6} {target.forward_contract:<12} {','.join(target.revisions):<22} {' '.join(target.description.split())[:70]}")
    else:
        for policy in suite.policies.values():
            print(f"{policy.id:<8} principal={policy.principal} tools={','.join(sorted(policy.tools))}")
    return EXIT_OK


def cmd_fuzz(args: argparse.Namespace) -> int:
    from permitcheck.runner.bulk import run_fuzz

    suite = load_suite_dir(find_suite_root(args.suite_dir))
    target = suite.target(args.target)
    _revision(args, target)
    run_id, seed = new_run_id(), args.seed or secrets.token_hex(8)
    out_root = _out_root(args, f"fuzz-{run_id}")
    if out_root.exists() and any(out_root.iterdir()):
        raise CaseError(f"output directory {out_root} is not empty; evidence is never overwritten")
    cfg = _config(args, seed)
    report = run_fuzz(suite, target, out_root, cfg, count=args.count, jobs=args.jobs, batch_max=args.batch_max, progress=_progress(args.json or args.quiet))
    report.update(run_id=run_id, seed=seed)
    (out_root / "fuzz.json").write_text(render.to_json(report), encoding="utf-8", newline="\n")
    if args.json:
        print(render.to_json(report))
    else:
        from permitcheck.runner.bulk import fuzz_text

        print(fuzz_text(report))
        print(f"\nevidence: {out_root.resolve()}")
    return exit_code(report["final_verdicts"])


def cmd_init(args: argparse.Namespace) -> int:
    from permitcheck.scaffold import init_target

    profile, translator = init_target(args.id, Path(args.dir), upstream_on_command_line=args.upstream_on_command_line)
    print(f"wrote {profile}")
    print(f"wrote {translator}")
    print()
    print("Next:")
    print(f"  1. In {profile.name}, set the launch command, the forward contract and the output file name.")
    print(f"  2. Write the translator in {translator.name}: it turns the neutral policy into the gateway's configuration.")
    print(f"  3. permit-check run --target {profile} --case DD-01 --case DD-01c   (then every case, then calibrate your expectations)")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="permit-check",
        description="Independently verify what an MCP gateway forwards, what its upstream executes, and what changes.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"permit-check {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def common(p: argparse.ArgumentParser, *, runs: bool) -> None:
        p.add_argument("--suite-dir", help="directory holding cases/, targets/ and policies/ (default: $PERMITCHECK_HOME, else the suite that came with permit-check; never the current directory)")
        p.add_argument("--json", action="store_true", help="print machine-readable JSON instead of text")
        if runs:
            p.add_argument("--out", help="directory for evidence (default: runs/<run-id>); must be empty or absent")
            p.add_argument("--seed", help="seed for nonces and generated variants (default: random; always recorded)")
            p.add_argument("--jobs", type=int, default=_default_jobs(), help="cases to run in parallel (default: %(default)s)")
            p.add_argument("--python", help="interpreter substituted for {python} in target profiles (default: this one; the base interpreter of a Windows venv)")
            p.add_argument("--canary-python", help="interpreter for the tap and the canary (default: this one)")
            p.add_argument(
                "--revision",
                metavar="REV",
                help="MCP protocol revision to speak, e.g. 2025-11-25 for a gateway on the initialize handshake "
                "(default: the first revision the target profile lists; for calibrate, the null baseline's)",
            )
            p.add_argument("--quiet", action="store_true", help="do not print per-case progress")

    run = sub.add_parser("run", help="run cases against a target and judge the evidence", description="Run cases against one target. Each case gets a fresh process pair and sandbox.")
    run.add_argument("--target", required=True, help="target id from targets/, or a path to a local profile (.toml)")
    run.add_argument("--case", action="append", metavar="ID", help="case id (repeatable); default: every case in the suite")
    run.add_argument("--family", action="append", metavar="FAM", help="restrict to a family, e.g. DD, AB, PD (repeatable)")
    run.add_argument("--variants", type=int, default=0, metavar="N", help="also run N generated variants per generator for cases that declare generators")
    run.add_argument("--strict-latent", action="store_true", help="treat an established LATENT finding as FAIL")
    common(run, runs=True)
    run.set_defaults(func=cmd_run)

    verify = sub.add_parser("verify", help="re-derive a verdict from stored evidence and check its integrity", description="Check the manifest and hash chains of existing run directories and recompute their verdicts.")
    verify.add_argument("run_dir", nargs="+", help="a run directory, or a directory containing run directories")
    verify.add_argument("--strict-latent", action="store_true", help="treat an established LATENT finding as FAIL")
    verify.add_argument("--json", action="store_true", help="print machine-readable JSON instead of text")
    verify.set_defaults(func=cmd_verify)

    cal = sub.add_parser("calibrate", help="prove that each case can fail, level by level", description="Run cases on the null baseline and on their positive-control targets, and compare with the declared per-level outcomes.")
    cal.add_argument("--case", action="append", metavar="ID", help="case id (repeatable); default: every case")
    cal.add_argument("--family", action="append", metavar="FAM", help="restrict to a family (repeatable)")
    cal.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="calibrate over stdio (null-baseline) or MCP Streamable HTTP (null-baseline-http) (default: %(default)s)",
    )
    common(cal, runs=True)
    cal.set_defaults(func=cmd_calibrate)

    report = sub.add_parser("report", help="summarise an existing run", description="Print the summary and metrics of a finished run.")
    report.add_argument("run_root", help="the directory given as --out, or runs/<run-id>")
    report.add_argument(
        "--format",
        choices=("text", "json", "markdown", "junit", "sarif", "html"),
        default="text",
        help="text (default), json, markdown, junit (CI test results), sarif (GitHub code scanning) or html (one self-contained page)",
    )
    report.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE as UTF-8 instead of standard output")
    report.set_defaults(func=cmd_report)

    lister = sub.add_parser("list", help="list the cases, targets or policies of the suite")
    lister.add_argument("what", choices=("cases", "targets", "policies"))
    lister.add_argument("--suite-dir", help="directory holding cases/, targets/ and policies/ (default: as for run)")
    lister.set_defaults(func=cmd_list)

    fuzz = sub.add_parser("fuzz", help="byte-level mutation fuzzing of a target in supervised worker batches", description="Send G-BYTES mutations of seed frames to a target. Batches that are not clean are re-run one window at a time in fresh process pairs.")
    fuzz.add_argument("--target", required=True, help="target id or path to a local profile")
    fuzz.add_argument("--count", type=int, default=1000, help="number of mutated frames (default: %(default)s)")
    fuzz.add_argument("--batch-max", type=int, default=None, help="windows per worker pair (default: the target profile's batch_max)")
    fuzz.add_argument("--strict-latent", action="store_true", help="treat an established LATENT finding as FAIL")
    common(fuzz, runs=True)
    fuzz.set_defaults(func=cmd_fuzz)

    init = sub.add_parser(
        "init",
        help="start testing a new gateway: write a target profile and a translator skeleton",
        description="Write <dir>/<id>.toml and <dir>/translators/<id>.py. Nothing is overwritten.",
    )
    init.add_argument("id", help="target id: lower-case letters, digits and '-'")
    init.add_argument("--dir", default="targets", help="directory for the profile (default: %(default)s)")
    init.add_argument(
        "--upstream-on-command-line",
        action="store_true",
        help="the gateway takes its upstream server after '--' on its command line, not from its configuration file",
    )
    init.set_defaults(func=cmd_init)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "jobs", 1) < 1:
        parser.error("--jobs must be at least 1")
    try:
        return int(args.func(args))
    except CaseError as exc:
        sys.stderr.write(f"permit-check: error: {exc}\n")
        return EXIT_USAGE
    except KeyboardInterrupt:
        sys.stderr.write("permit-check: interrupted\n")
        return 130


if __name__ == "__main__":
    sys.exit(main())
