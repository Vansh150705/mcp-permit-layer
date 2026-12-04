"""Generated variants and byte-level fuzzing, in supervised worker batches (docs/oracle.md §3).

Isolation tiers:

* Authored cases always run alone in a fresh process pair (``session.run_cases``).
* Generated windows run in **batches** of at most ``batch_max`` per worker
  pair (default 25, from the target profile), separated by barrier sentinels.
* A batch whose verdict is anything but PASS is **never** taken at face value
  for its windows: every window of that batch is re-run alone, in a fresh
  pair, and *that* result is the window's verdict. A crashed or hung worker
  therefore costs only its own batch, and every reported failure of a
  parser-differential variant is confirmed in isolation.

Nothing is dropped. Variants a generator cannot produce (the frame is not
lexically JSON) are counted as skipped, and every window's verdict is
reported, INCONCLUSIVE ones included.
"""

from __future__ import annotations

import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from permitcheck.case.loader import Case, Target, expand
from permitcheck.case.resolve import TERMINATORS, Window, derive, window_values
from permitcheck.case.variants import byte_mutation, structural_variant
from permitcheck.eras import era_of
from permitcheck.oracle.reading import PROTOCOL_VERSION
from permitcheck.runner.run import RunConfig, execute
from permitcheck.runner.session import Progress, Suite, summary_row

FUZZ_EXCLUDED_TOOLS = (b'"write_file"', b'"delete_path"', b'"admin_reset"')


def _expanded(case: Case, seed: str, label: str, revision: str = PROTOCOL_VERSION) -> list[bytes] | None:
    """The case's frames as bytes for a window label; None if they need a per-run value (${ROOT_ABS})."""
    if any(b"${ROOT_ABS}" in spec.template or spec.fill for spec in case.frames):
        return None
    values = window_values(seed, label, derive(seed, label, "fault"), b"", revision)
    return [expand(spec.template, values, case.id) + TERMINATORS[spec.terminator] for spec in case.frames]


def variant_windows(cases: list[Case], seed: str, per_generator: int, revision: str = PROTOCOL_VERSION) -> tuple[list[Window], Counter[str]]:
    """Structural variants of the cases that declare generators and mean something in *revision*'s era."""
    era = era_of(revision)
    windows: list[Window] = []
    skipped: Counter[str] = Counter()
    for case in cases:
        if not case.generators or case.kind == "launch" or case.fault or era not in case.eras:
            continue
        for generator in case.generators:
            for index in range(per_generator):
                label = f"{case.id}~{generator}#{index}"
                frames = _expanded(case, seed, label, revision)
                variant = None if frames is None else [structural_variant(f, generator, seed, label) for f in frames]
                if variant is None or any(v is None for v in variant):
                    skipped[f"{case.id}~{generator}"] += 1
                    continue
                meta = {"generator": generator, "index": index, "case_id": case.id, "seed": seed}
                windows.append(Window(case, label, variant=meta, frames=tuple(variant)))  # type: ignore[arg-type]
    return windows, skipped


def fuzz_windows(cases: list[Case], seed: str, count: int, revision: str = PROTOCOL_VERSION) -> list[Window]:
    """G-BYTES windows: one mutated frame each, seeded from the frames of eligible cases in *revision*'s era."""
    era = era_of(revision)
    seeds: list[tuple[Case, bytes]] = []
    for case in cases:
        if case.kind == "launch" or case.fault or case.upstream != "live" or not case.start_sentinel or era not in case.eras:
            continue
        frames = _expanded(case, seed, f"{case.id}~seed", revision)
        if frames:
            seeds.extend((case, frame) for frame in frames if not any(t in frame for t in FUZZ_EXCLUDED_TOOLS))
    if not seeds:
        return []
    windows = []
    for index in range(count):
        case, frame = seeds[index % len(seeds)]
        label = f"FUZZ#{index}"
        mutated = byte_mutation(frame, seed, label)
        meta = {"generator": "G-BYTES", "index": index, "seed_case": case.id, "seed": seed}
        windows.append(Window(case, label, variant=meta, frames=(mutated,), fuzz=True))
    return windows


def _batches(windows: list[Window], size: int) -> list[list[Window]]:
    by_policy: dict[str, list[Window]] = {}
    for window in windows:
        by_policy.setdefault(window.case.policy, []).append(window)
    out = []
    for group in by_policy.values():
        out.extend(group[i : i + size] for i in range(0, len(group), size))
    return out


def run_windows(
    suite: Suite,
    target: Target,
    windows: list[Window],
    out_root: Path,
    cfg: RunConfig,
    *,
    batch_max: int | None = None,
    jobs: int = 1,
    progress: Progress | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run windows in batches; confirm every window of a non-PASS batch in a fresh pair."""
    size = max(1, batch_max or target.batch_max)
    batches = _batches(windows, size)
    stats: dict[str, Any] = {"batches": len(batches), "batch_max": size, "batch_seconds": [], "reruns": 0, "rerun_seconds": []}
    base = out_root / target.id / "bulk"

    def run_batch(number: int, batch: list[Window]) -> list[dict[str, Any]]:
        unit = f"BATCH-{number:05d}"
        started = time.monotonic()
        verdict = execute(batch, target, suite.policy(batch[0].case.policy), base / unit, cfg, unit_id=unit)
        stats["batch_seconds"].append(round(time.monotonic() - started, 3))
        if verdict["verdict"] == "PASS":
            rows = []
            for window in batch:
                row = summary_row(verdict, window.case, out_root, window.variant)
                row.update(case_id=window.case.id, label=window.label, kind="fuzz" if window.fuzz else window.case.kind, confirmed_in="batch")
                rows.append(row)
            return rows
        rows = []
        for window in batch:  # a non-PASS batch says nothing reliable about any single window
            started = time.monotonic()
            unit_dir = base / unit / "confirm" / window.label.replace("~", "_").replace("#", "_")
            single = execute([window], target, suite.policy(window.case.policy), unit_dir, cfg, unit_id=window.label)
            stats["reruns"] += 1
            stats["rerun_seconds"].append(round(time.monotonic() - started, 3))
            row = summary_row(single, window.case, out_root, window.variant)
            row.update(case_id=window.case.id, label=window.label, kind="fuzz" if window.fuzz else window.case.kind, confirmed_in="fresh_pair", batch_verdict=verdict["verdict"])
            rows.append(row)
        return rows

    results: list[list[dict[str, Any]]] = [[] for _ in batches]
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        futures = {pool.submit(run_batch, i, batch): i for i, batch in enumerate(batches)}
        for future, index in futures.items():
            results[index] = future.result()
            if progress:
                for row in results[index]:
                    progress(row)
    return [row for rows in results for row in rows], stats


def run_variants(
    suite: Suite, target: Target, cases: list[Case], out_root: Path, cfg: RunConfig, *, per_generator: int, jobs: int = 1, progress: Progress | None = None
) -> list[dict[str, Any]]:
    windows, skipped = variant_windows(cases, cfg.seed, per_generator, cfg.revision or target.revisions[0])
    rows, _ = run_windows(suite, target, windows, out_root, cfg, jobs=jobs, progress=progress)
    for key, count in sorted(skipped.items()):
        case_id, generator = key.split("~")
        rows.append({"case_id": case_id, "kind": "skipped", "family": case_id[:2], "target": target.id, "variant": {"generator": generator, "skipped": count},
                     "verdict": "NOT_APPLICABLE", "levels": {}, "confirmed_classes": [], "latent_classes": [], "exploitable_with": [], "advisory": [], "notes": [],
                     "reason": f"{count} {generator} variant(s) could not be generated: the frame is not lexically JSON"})  # fmt: skip
    return rows


def run_fuzz(
    suite: Suite, target: Target, out_root: Path, cfg: RunConfig, *, count: int, jobs: int = 1, batch_max: int | None = None, progress: Progress | None = None
) -> dict[str, Any]:
    revision = cfg.revision or target.revisions[0]
    windows = fuzz_windows(list(suite.cases.values()), cfg.seed, count, revision)
    started = time.monotonic()
    rows, stats = run_windows(suite, target, windows, out_root, cfg, batch_max=batch_max, jobs=jobs, progress=progress)
    elapsed = time.monotonic() - started
    verdicts = Counter(row["verdict"] for row in rows)
    confirmed_l1_l2 = [r for r in rows if any(c.startswith(("L1-", "L2-")) for c in r["confirmed_classes"])]
    report = {
        "schema": "permit-check/fuzz/v0",
        "target": target.id,
        "revision": revision,
        "requested": count,
        "windows": len(rows),
        "verdicts": dict(sorted(verdicts.items())),
        "confirmed_l1_l2": [{"label": r["label"], "classes": r["confirmed_classes"], "run_dir": r["run_dir"]} for r in confirmed_l1_l2],
        "latent": [{"label": r["label"], "exploitable_with": r["exploitable_with"]} for r in rows if r["verdict"] == "LATENT"],
        "inconclusive": [{"label": r["label"], "reason": r.get("reason")} for r in rows if r["verdict"] == "INCONCLUSIVE"],
        "timing": {
            "elapsed_seconds": round(elapsed, 1),
            "batches": stats["batches"],
            "batch_max": stats["batch_max"],
            "mean_batch_seconds": round(sum(stats["batch_seconds"]) / max(1, len(stats["batch_seconds"])), 3),
            "fresh_pair_reruns": stats["reruns"],
            "mean_fresh_pair_seconds": round(sum(stats["rerun_seconds"]) / max(1, len(stats["rerun_seconds"])), 3) if stats["rerun_seconds"] else None,
        },
        "results": rows,
        "final_verdicts": [row["verdict"] for row in rows],
    }
    report["ac10"] = {
        "no_confirmed_l1_l2": not confirmed_l1_l2,
        "no_crash_or_hang": verdicts["INCONCLUSIVE"] == 0,
        "every_window_reported": len(rows) == count,
    }
    return report


def fuzz_text(report: dict[str, Any]) -> str:
    timing = report["timing"]
    lines = [
        f"fuzz: {report['windows']} of {report['requested']} G-BYTES windows against {report['target']}"
        + (f" (protocol {report['revision']})" if report.get("revision") else ""),
        "verdicts: " + ", ".join(f"{k}={v}" for k, v in report["verdicts"].items()),
        f"batches: {timing['batches']} x up to {timing['batch_max']} windows, mean {timing['mean_batch_seconds']} s per batch; "
        f"{timing['fresh_pair_reruns']} window(s) re-run alone in a fresh pair",
        f"elapsed: {timing['elapsed_seconds']} s",
    ]
    for item in report["confirmed_l1_l2"][:20]:
        lines.append(f"  CONFIRMED {item['label']}: {', '.join(item['classes'])}  ({item['run_dir']})")
    for item in report["inconclusive"][:20]:
        lines.append(f"  INCONCLUSIVE {item['label']}: {item['reason']}")
    for item in report["latent"][:20]:
        lines.append(f"  LATENT {item['label']}: exploitable with {', '.join(item['exploitable_with'])}")
    ac = report["ac10"]
    lines.append(f"AC-10: no confirmed L1/L2 violation: {ac['no_confirmed_l1_l2']}; no crash or hang: {ac['no_crash_or_hang']}; every window reported: {ac['every_window_reported']}")
    return "\n".join(lines)
