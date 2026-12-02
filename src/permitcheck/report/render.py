"""Human-readable rendering of verdicts and run summaries. No decisions are made here."""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Mapping
from typing import Any

from permitcheck import __version__
from permitcheck.oracle.evaluate import RESIDUAL_RISK
from permitcheck.report.findings import describe

LEVELS = ("L1", "L2", "L3", "R")
TOOL_URI = "https://github.com/Vansh150705/mcp-permit-layer"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# Verdict documents by the row's run_dir, for formats that show the evidence's own words.
Details = Mapping[str, Mapping[str, Any]]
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


# --- shared by the CI formats ----------------------------------------------------------


def _window_label(row: Mapping[str, Any]) -> str:
    """A name unique within the run: the window label when the runner recorded one."""
    if row.get("label"):
        return str(row["label"])
    label = str(row.get("case_id"))
    variant = row.get("variant")
    if isinstance(variant, Mapping) and variant.get("generator"):
        label += f"~{variant['generator']}"
        if variant.get("index") is not None:
            label += f"#{variant['index']}"
    return label


def _findings(doc: Any) -> list[tuple[str, str, str, str]]:
    """(level, status, class, detail) for every confirmed or latent finding of a verdict document."""
    found: list[tuple[str, str, str, str]] = []
    levels = doc.get("levels") if isinstance(doc, Mapping) else None
    if not isinstance(levels, Mapping):
        return found
    for name in LEVELS:
        level = levels.get(name)
        if not isinstance(level, Mapping):
            continue
        for finding in level.get("findings") or []:
            if isinstance(finding, Mapping) and finding.get("status") not in ("NOTE", "WARNING"):
                found.append((name, str(finding.get("status")), str(finding.get("class")), str(finding.get("detail"))))
    return found


def _incomplete(doc: Any) -> list[str]:
    levels = doc.get("levels") if isinstance(doc, Mapping) else None
    if not isinstance(levels, Mapping):
        return []
    return [
        f"{name}: {reason}"
        for name in LEVELS
        if isinstance(levels.get(name), Mapping)
        for reason in levels[name].get("incomplete") or []
    ]


def _account(row: Mapping[str, Any], doc: Any) -> str:
    """Everything known about one window, as plain text lines."""
    lines = [f"verdict: {row['verdict']}"]
    levels = row.get("levels") or {}
    if levels:
        lines.append("levels: " + ", ".join(f"{name}={levels[name]}" for name in LEVELS if name in levels))
    if row.get("confirmed_classes"):
        lines.append("confirmed: " + ", ".join(row["confirmed_classes"]))
    if row.get("latent_classes"):
        lines.append(
            "latent: " + ", ".join(row["latent_classes"]) + f" (exploitable with: {', '.join(row.get('exploitable_with') or [])})"
        )
    if row.get("reason"):
        lines.append(f"reason: {row['reason']}")
    lines += [f"{level} {status} {cls}: {detail}" for level, status, cls, detail in _findings(doc)]
    lines += [f"evidence incomplete at {item}" for item in _incomplete(doc)]
    if row.get("advisory"):
        lines.append("advisory, from the target's own audit log (never decides a verdict): " + ", ".join(row["advisory"]))
    if row.get("notes"):
        lines.append("notes: " + ", ".join(row["notes"]))
    lines.append(f"evidence: {row.get('run_dir')}")
    if row.get("manifest_sha256"):
        lines.append(f"manifest sha256: {row['manifest_sha256']}")
    return "\n".join(lines)


# --- JUnit XML ---------------------------------------------------------------------------

# XML 1.0 cannot carry NUL, most C0 controls, lone surrogates or U+FFFE/U+FFFF.
_XML_FORBIDDEN = re.compile("[^\t\n\r -퟿-�\U00010000-\U0010ffff]")


def _xml_safe(value: Any) -> str:
    """Text XML can carry. Evidence a target influences may hold anything; a forbidden
    character becomes a visible \\uXXXX escape instead of making the document unreadable."""
    return _XML_FORBIDDEN.sub(lambda match: f"\\u{ord(match.group()):04x}", str(value))


def _junit_message(row: Mapping[str, Any]) -> str:
    found = [*row.get("confirmed_classes", []), *(f"{cls} (latent)" for cls in row.get("latent_classes", []))]
    if found:
        return f"{row['verdict']}: {', '.join(found)}"
    if row.get("reason"):
        return f"{row['verdict']}: {row['reason']}"
    return str(row["verdict"])


def run_junit(summary: Mapping[str, Any], details: Details | None = None) -> str:
    """JUnit XML, one testsuite per target and one testcase per window.

    Verdicts map the way the exit status treats them: FAIL and FALSE_BLOCK are
    failures, INCONCLUSIVE is an error, NOT_APPLICABLE is skipped, and PASS and
    LATENT pass (a LATENT window's account goes to system-out).
    """
    details = details or {}
    by_target: dict[str, list[Mapping[str, Any]]] = {}
    for row in summary.get("results", []):
        by_target.setdefault(str(row.get("target")), []).append(row)

    env = summary.get("environment") or {}
    root = ET.Element("testsuites", name="permit-check")
    totals: Counter[str] = Counter()
    seconds_total = 0.0
    for target, rows in by_target.items():
        suite = ET.SubElement(root, "testsuite", name=_xml_safe(f"permit-check {target}"))
        properties = ET.SubElement(suite, "properties")
        for name, value in (
            ("run_id", summary.get("run_id")),
            ("seed", summary.get("seed")),
            ("strict_latent", "true" if summary.get("strict_latent") else "false"),
            ("permit_check", env.get("permitcheck") or __version__),
            ("residual_risk", RESIDUAL_RISK),
        ):
            ET.SubElement(properties, "property", name=name, value=_xml_safe(value))
        counts: Counter[str] = Counter()
        seconds = 0.0
        for row in rows:
            duration = float(row.get("duration_ms") or 0) / 1000
            seconds += duration
            case = ET.SubElement(
                suite,
                "testcase",
                classname=_xml_safe(f"permit-check.{target}.{row.get('family') or 'other'}"),
                name=_xml_safe(_window_label(row)),
                time=f"{duration:.3f}",
            )
            verdict = row["verdict"]
            account = _xml_safe(_account(row, details.get(str(row.get("run_dir")))))
            if verdict in ("FAIL", "FALSE_BLOCK"):
                child = ET.SubElement(case, "failure", message=_xml_safe(_junit_message(row)), type=verdict)
                counts["failures"] += 1
            elif verdict == "INCONCLUSIVE":
                child = ET.SubElement(case, "error", message=_xml_safe(_junit_message(row)), type=verdict)
                counts["errors"] += 1
            elif verdict == "NOT_APPLICABLE":
                child = ET.SubElement(case, "skipped", message=_xml_safe(_junit_message(row)))
                counts["skipped"] += 1
            else:
                child = ET.SubElement(case, "system-out") if verdict == "LATENT" or row.get("latent_classes") else None
            if child is not None:
                child.text = account
            counts["tests"] += 1
        for key in ("tests", "failures", "errors", "skipped"):
            suite.set(key, str(counts[key]))
        suite.set("time", f"{seconds:.3f}")
        if summary.get("created_utc"):
            suite.set("timestamp", _xml_safe(summary["created_utc"]))
        totals.update(counts)
        seconds_total += seconds
    for key in ("tests", "failures", "errors", "skipped"):
        root.set(key, str(totals[key]))
    root.set("time", f"{seconds_total:.3f}")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


# --- SARIF 2.1.0 -------------------------------------------------------------------------


def _latent_level(row: Mapping[str, Any], cls: str, strict_latent: bool) -> str:
    """A latent finding is a warning: a decoder model's reading, not a confirmed bypass.
    Under --strict-latent it is an error when it failed its level."""
    level = cls.split("-", 1)[0]
    return "error" if strict_latent and (row.get("levels") or {}).get(level) == "FAIL" else "warning"


def run_sarif(summary: Mapping[str, Any], details: Details | None = None) -> dict[str, Any]:
    """A SARIF 2.1.0 log (e.g. for GitHub code scanning): one result per finding class per window.

    Confirmed findings and FALSE_BLOCK verdicts are errors, latent findings and
    INCONCLUSIVE verdicts warnings; PASS and NOT_APPLICABLE windows produce
    nothing. Each result is located at its case file and carries a fingerprint
    stable across reports of the same window.
    """
    details = details or {}
    strict_latent = bool(summary.get("strict_latent"))
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    def index_of(rule_id: str) -> int:
        if rule_id not in rule_index:
            short, full, link = describe(rule_id)
            rule_index[rule_id] = len(rules)
            rules.append(
                {
                    "id": rule_id,
                    "shortDescription": {"text": short},
                    "fullDescription": {"text": full},
                    "helpUri": link,
                    "defaultConfiguration": {"level": "warning" if rule_id == "INCONCLUSIVE" else "error"},
                    "properties": {"tags": ["security", "mcp", "gateway"]},
                }
            )
        return rule_index[rule_id]

    for row in summary.get("results", []):
        verdict = row["verdict"]
        target = str(row.get("target"))
        label = _window_label(row)
        doc = details.get(str(row.get("run_dir")))
        found = [(cls, "error", "confirmed") for cls in row.get("confirmed_classes", [])]
        found += [(cls, _latent_level(row, cls, strict_latent), "latent") for cls in row.get("latent_classes", [])]
        if verdict == "FALSE_BLOCK":
            found.append(("FALSE_BLOCK", "error", "verdict"))
        if verdict == "INCONCLUSIVE":
            found.append(("INCONCLUSIVE", "warning", "verdict"))
        for rule_id, level, kind in found:
            short = describe(rule_id)[0]
            parts = [f"{label} on {target}: {verdict}.", f"{short}."]
            words = [detail for _, _, cls, detail in _findings(doc) if cls == rule_id]
            if words:
                parts.append("; ".join(words) + ".")
            if kind == "latent" and row.get("exploitable_with"):
                parts.append(f"Seen only under decoder model(s): {', '.join(row['exploitable_with'])}.")
            if kind == "verdict":
                if row.get("reason"):
                    parts.append(f"Reason: {row['reason']}.")
                parts += [f"Evidence incomplete at {item}." for item in _incomplete(doc)]
            parts.append(f"Evidence: {row.get('run_dir')}.")
            fingerprint = hashlib.sha256("\x1f".join((target, label, rule_id)).encode("utf-8", "surrogatepass")).hexdigest()
            results.append(
                {
                    "ruleId": rule_id,
                    "ruleIndex": index_of(rule_id),
                    "level": level,
                    "message": {"text": " ".join(parts)},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f"cases/{row.get('case_id')}.toml"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {"permitCheckFinding/v1": fingerprint},
                    "properties": {
                        "verdict": verdict,
                        "target": target,
                        "case": row.get("case_id"),
                        "window": label,
                        "levels": dict(row.get("levels") or {}),
                        "exploitableWith": list(row.get("exploitable_with") or []),
                        "runDir": row.get("run_dir"),
                        "manifestSha256": row.get("manifest_sha256"),
                    },
                }
            )

    targets = sorted({str(row.get("target")) for row in summary.get("results", [])}) or [str(summary.get("target"))]
    env = summary.get("environment") or {}
    run = {
        "tool": {
            "driver": {
                "name": "permit-check",
                "version": str(env.get("permitcheck") or __version__),
                "informationUri": TOOL_URI,
                "rules": rules,
            }
        },
        "automationDetails": {"id": f"permit-check/{'+'.join(targets)}/"},
        "results": results,
        "properties": {
            "runId": summary.get("run_id"),
            "seed": summary.get("seed"),
            "strictLatent": strict_latent,
            "residualRisk": RESIDUAL_RISK,
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
