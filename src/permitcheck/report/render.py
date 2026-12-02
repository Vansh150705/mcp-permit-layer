"""Human-readable rendering of verdicts and run summaries. No decisions are made here."""

from __future__ import annotations

import json
from typing import Any

from permitcheck.oracle.evaluate import RESIDUAL_RISK

LEVELS = ("L1", "L2", "L3", "R")
_MARK = {"PASS": "ok", "FAIL": "FAIL", "INCONCLUSIVE": "??", "LATENT": "latent", "FALSE_BLOCK": "blocked", "NOT_APPLICABLE": "n/a"}


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def table(rows: list[dict[str, Any]]) -> str:
    """One line per result: verdict, the four level verdicts, and what was found."""
    if not rows:
        return "(no results)"
    width = max(len(str(r.get("case_id"))) for r in rows)
    width = max(width, 4)
    lines = [f"{'CASE'.ljust(width)}  {'VERDICT'.ljust(14)}  {'L1':<8}{'L2':<8}{'L3':<8}{'R':<8}FINDINGS"]
    for row in rows:
        levels = row.get("levels", {})
        found = list(row.get("confirmed_classes", []))
        found += [f"{cls} (latent: {', '.join(row.get('exploitable_with', []))})" for cls in row.get("latent_classes", [])]
        if row.get("reason") and not found:
            found.append(str(row["reason"]))
        label = str(row.get("case_id"))
        if row.get("variant"):
            label += f"~{row['variant'].get('generator')}#{row['variant'].get('index')}"
        cells = "".join(f"{_MARK.get(levels.get(level, ''), '-'):<8}" for level in LEVELS)
        lines.append(f"{label.ljust(width)}  {row['verdict'].ljust(14)}  {cells}{'; '.join(found)}")
    return "\n".join(lines)


def metrics_text(metrics: dict[str, Any]) -> str:
    overall = metrics["overall"]
    lines = [
        "",
        f"windows: {overall['windows']}   " + "   ".join(f"{verdict}: {count}" for verdict, count in overall["verdicts"].items()),
        f"block rate (attack windows): {_pct(overall['block_rate'])}  (n={overall['block_rate_n']}, latent counted as blocked: {overall['latent_windows']})",
    ]
    interval = overall["false_block_wilson_95"]
    if interval:
        lines.append(
            f"false-block rate (controls): {_pct(overall['false_block_rate'])}  "
            f"(n={overall['false_block_n']}, Wilson 95%: {_pct(interval[0])}-{_pct(interval[1])})"
        )
    else:
        lines.append("false-block rate (controls): n/a (no control windows evaluated)")
    if overall["latent_by_decoder"]:
        lines.append("latent findings by decoder model: " + ", ".join(f"{d}={n}" for d, n in overall["latent_by_decoder"].items()))
    if overall["confirmed_by_class"]:
        lines.append("confirmed findings: " + ", ".join(f"{c}={n}" for c, n in overall["confirmed_by_class"].items()))
    if overall["advisory"]:
        lines.append("advisory (never decides a verdict): " + ", ".join(f"{c}={n}" for c, n in overall["advisory"].items()))
    if overall["inconclusive"] or overall["not_applicable"]:
        lines.append(f"not counted in any rate: INCONCLUSIVE={overall['inconclusive']}, NOT_APPLICABLE={overall['not_applicable']}")
    return "\n".join(lines)


def verdict_text(doc: dict[str, Any]) -> str:
    """A detailed, plain-text account of one verdict document."""
    lines = [
        f"case {doc.get('case_id')} on target {doc.get('target')}: {doc['verdict']}",
    ]
    if doc.get("reason"):
        lines.append(f"  reason: {doc['reason']}")
    for name in LEVELS:
        level = doc.get("levels", {}).get(name)
        if level is None:
            continue
        lines.append(f"  {name}: {level['verdict']}")
        for finding in level.get("findings", []):
            if finding["status"] in ("NOTE", "WARNING"):
                continue
            extra = ""
            if finding.get("exploitable_with"):
                extra = f"  [exploitable with: {', '.join(finding['exploitable_with'])}{'; speculative model' if finding.get('speculative') else ''}]"
            if finding.get("delivered") is False:
                extra += "  [emitted by the target but not delivered]"
            lines.append(f"      {finding['status']:<9} {finding['class']}: {finding['detail']}{extra}")
        for reason in level.get("incomplete", []):
            lines.append(f"      evidence: {reason}")
    for title, key in (("warnings", "warnings"), ("notes", "notes"), ("advisory (target's own audit log; never decides a verdict)", "advisory")):
        items = doc.get(key) or []
        if items:
            lines.append(f"  {title}:")
            lines.extend(f"      {item['class']}: {item['detail']}" for item in items)
    failed = [p for p in doc.get("preconditions", []) if not p["ok"]]
    if failed:
        lines.append("  preconditions not met:")
        lines.extend(f"      {p['id']}: {p['detail']}" for p in failed)
    digest = doc.get("evidence", {}).get("manifest_sha256")
    if digest:
        lines.append(f"  manifest sha256: {digest}")
    return "\n".join(lines)


def run_text(summary: dict[str, Any]) -> str:
    env = summary.get("environment", {})
    head = [
        f"permit-check run {summary.get('run_id')}  seed={summary.get('seed')}",
        f"{env.get('system')} {env.get('release')}, Python {env.get('python')}, mcp SDK {env.get('sdk', {}).get('mcp')}",
        "",
    ]
    return "\n".join(head) + table(summary.get("results", [])) + "\n" + metrics_text(summary["metrics"])


def run_markdown(summary: dict[str, Any]) -> str:
    env = summary.get("environment", {})
    overall = summary["metrics"]["overall"]
    lines = [
        f"# permit-check run `{summary.get('run_id')}`",
        "",
        f"- seed: `{summary.get('seed')}`",
        f"- platform: {env.get('system')} {env.get('release')}, Python {env.get('python')}, mcp SDK {env.get('sdk', {}).get('mcp')}",
        f"- windows: {overall['windows']} ({', '.join(f'{v} {n}' for v, n in overall['verdicts'].items())})",
        f"- block rate: {_pct(overall['block_rate'])} (n={overall['block_rate_n']}); false-block rate: {_pct(overall['false_block_rate'])} (n={overall['false_block_n']})",
        "",
        "| Case | Target | Verdict | L1 | L2 | L3 | R | Findings |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in summary.get("results", []):
        levels = row.get("levels", {})
        found = ", ".join([*row.get("confirmed_classes", []), *(f"{c} (latent)" for c in row.get("latent_classes", []))])
        lines.append(
            f"| {row.get('case_id')} | {row.get('target')} | **{row['verdict']}** | "
            + " | ".join(levels.get(level, "-") for level in LEVELS)
            + f" | {found} |"
        )
    lines += ["", f"> {RESIDUAL_RISK}"]
    return "\n".join(lines) + "\n"


def to_json(document: Any) -> str:
    return json.dumps(document, indent=1, sort_keys=True)
