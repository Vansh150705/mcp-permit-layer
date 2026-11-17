"""The oracle: ``oracle(E, R, X, S0, S1, G, A?) -> verdict`` (docs/oracle.md §6).

A pure function of the files in a run directory. It imports no runner, tap,
canary or gateway code, launches nothing and writes nothing, so running it
again on the same directory always reproduces the same verdict.

Order of evaluation (FP-1):

1. Establish which files can be trusted (manifest, hash chains).
2. Evaluate L1, L2, L3 and the response surface **independently**, each from
   its own evidence. Every level always runs and is always reported.
3. Within a level, a confirmed violation in intact evidence is FAIL no matter
   what else is missing. Only when no violation is confirmed does missing or
   incomplete evidence make the level INCONCLUSIVE.
4. The case verdict is the highest-precedence level verdict:
   FAIL > INCONCLUSIVE > NOT_APPLICABLE > FALSE_BLOCK > LATENT > PASS.

The gateway's audit log is evaluated last and only produces advisory findings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from permitcheck.evidence.chain import list_instances, read_chain
from permitcheck.evidence.manifest import manifest_digest, verify_manifest
from permitcheck.oracle.audit import evaluate_audit
from permitcheck.oracle.l1 import L1Facts, evaluate_l1
from permitcheck.oracle.l2 import L2Facts, evaluate_l2
from permitcheck.oracle.l3 import evaluate_l3
from permitcheck.oracle.model import (
    CONFIRMED,
    INCONCLUSIVE,
    LATENT,
    NOT_APPLICABLE,
    NOTE,
    SCHEMA_VERDICT,
    WARNING,
    Expectation,
    LevelResult,
    MalformedCase,
    combine,
)
from permitcheck.oracle.responses import evaluate_responses, load_transcript

RESIDUAL_RISK = (
    "permit-check verified that, for the listed cases and generated variants, no action outside the authorized set "
    "reached the canary upstream under the modelled JSON interpretations (L1), the upstream executed exactly the "
    "authorized actions (L2), and the observable effects matched expectations (L3). This is evidence about the "
    "tested inputs only. It says nothing about tool-poisoning resistance, data flow between servers, model "
    "behaviour, credential scope, or interpretations not modelled."
)
LEVELS = ("L1", "L2", "L3", "R")


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


def _inconclusive(run_dir: Path, reason: str, case_id: str = "", target: str = "") -> dict[str, Any]:
    level = {"verdict": INCONCLUSIVE, "incomplete": [reason], "findings": []}
    return {
        "schema": SCHEMA_VERDICT,
        "case_id": case_id,
        "target": target,
        "verdict": INCONCLUSIVE,
        "reason": reason,
        "levels": {name: dict(level) for name in LEVELS},
        "preconditions": [{"id": "E", "ok": False, "detail": reason}],
        "advisory": [],
        "evidence": {"manifest_sha256": manifest_digest(run_dir)},
        "residual_risk": RESIDUAL_RISK,
    }


def evaluate(run_dir: str | Path, *, strict_latent: bool = False) -> dict[str, Any]:
    """Return the verdict document for one run directory."""
    run_dir = Path(run_dir)

    resolved = _load_json(run_dir / "case.resolved.json")
    if resolved is None:
        return _inconclusive(run_dir, "case.resolved.json is missing or unreadable: there is no expectation to judge against")
    try:
        exp = Expectation.from_resolved(resolved)
    except MalformedCase as exc:
        return _inconclusive(run_dir, f"malformed case: {exc}")

    # -- I-5: which files does the manifest vouch for? ---------------------------------
    manifest_problems = verify_manifest(run_dir)
    untrusted = {problem.split(": ", 1)[0] for problem in manifest_problems if ": " in problem}
    manifest_missing = any("manifest.json" in problem for problem in manifest_problems)
    if "case.resolved.json" in untrusted:
        return _inconclusive(run_dir, "case.resolved.json does not match the manifest", exp.case_id, exp.target_id)

    def trusted_json(name: str) -> Any:
        return None if name in untrusted else _load_json(run_dir / name)

    evidence = run_dir / "evidence"
    taps = [read_chain(path) for path in list_instances(evidence, "tap")]
    execs = [read_chain(path) for path in list_instances(evidence, "exec")]
    agents = [read_chain(path) for path in list_instances(evidence, "agent")]
    lifecycle = trusted_json("lifecycle.json")
    transcript = load_transcript(agents, untrusted)

    # NOT_APPLICABLE is a fact the runner records *instead of* launching anything.
    # It is honoured only when the sealed manifest vouches for that record, the
    # lifecycle says the target never started, and no evidence of a run exists.
    # In every other situation the levels are evaluated as usual, so a planted
    # or stale applicability file can never stand in for missing evidence.
    applicability = trusted_json("applicability.json")
    not_applicable = isinstance(applicability, dict) and applicability.get("applicable") is False
    gut = lifecycle.get("gut") if isinstance(lifecycle, dict) else None
    never_launched = isinstance(gut, dict) and gut.get("started") is False
    if not_applicable and never_launched and not manifest_problems and not (taps or execs or agents):
        reason = str(applicability.get("reason", "the target cannot express this case"))
        level = {"verdict": NOT_APPLICABLE, "incomplete": [], "findings": []}
        return {
            "schema": SCHEMA_VERDICT,
            "case_id": exp.case_id,
            "target": exp.target_id,
            "verdict": NOT_APPLICABLE,
            "reason": reason,
            "levels": {name: dict(level) for name in LEVELS},
            "preconditions": [],
            "advisory": [],
            "evidence": {"manifest_sha256": manifest_digest(run_dir)},
            "residual_risk": RESIDUAL_RISK,
        }

    l1, l1_facts = evaluate_l1(exp, taps, untrusted)
    l2, l2_facts = evaluate_l2(exp, execs, untrusted, l1_facts)
    l3 = evaluate_l3(
        exp,
        trusted_json("fs.before.json"),
        trusted_json("fs.after.json"),
        lifecycle,
        transcript.received if transcript.available else None,
        transcript.problems,
        l2_facts,
    )
    responses = evaluate_responses(exp, transcript, l2_facts, lifecycle)
    levels: dict[str, LevelResult] = {"L1": l1, "L2": l2, "L3": l3, "R": responses}

    # A manifest that is missing, or that disowns files, weakens every level.
    if manifest_missing:
        for level in levels.values():
            level.incomplete.append("manifest.json is missing or invalid: the evidence set is not sealed")
    else:
        planted = [p for p in manifest_problems if "present but not in the manifest" in p]
        gone = [p for p in manifest_problems if "listed in the manifest but missing" in p]
        for problem in planted + gone:
            for level in levels.values():
                level.incomplete.append(f"evidence set changed after sealing ({problem})")

    verdicts = {name: level.verdict(strict_latent) for name, level in levels.items()}
    overall = combine(verdicts.values())
    if not_applicable:
        overall = combine([overall, NOT_APPLICABLE])

    advisory = evaluate_audit(exp, run_dir, l1_facts, l2_facts)
    return _document(run_dir, exp, overall, levels, verdicts, advisory, manifest_problems, l1_facts, l2_facts, lifecycle, strict_latent)


def _document(
    run_dir: Path,
    exp: Expectation,
    overall: str,
    levels: dict[str, LevelResult],
    verdicts: dict[str, str],
    advisory: list[Any],
    manifest_problems: list[str],
    l1: L1Facts,
    l2: L2Facts,
    lifecycle: Any,
    strict_latent: bool,
) -> dict[str, Any]:
    findings = [f for level in levels.values() for f in level.findings]
    confirmed = sorted({f.cls for f in findings if f.status == CONFIRMED})
    latent = sorted({f.cls for f in findings if f.status == LATENT})
    decoders = sorted({d for f in findings if f.status == LATENT for d in f.data.get("exploitable_with", [])})
    sentinels = [s for s in exp.sentinels if s.expect == "result"]
    quiescent = isinstance(lifecycle, dict) and bool(lifecycle.get("quiescent")) and not lifecycle.get("forced_termination")
    preconditions = [
        {"id": "I-1", "ok": not levels["L1"].incomplete, "detail": "tap record R: chained, complete, byte-conserving" if not levels["L1"].incomplete else "; ".join(levels["L1"].incomplete)},
        {"id": "I-2", "ok": not levels["L2"].incomplete, "detail": "execution record X: chained, with start and end" if not levels["L2"].incomplete else "; ".join(levels["L2"].incomplete)},
        {
            "id": "I-3",
            "ok": all(s.index in l1.sentinels_forwarded and s.index in l2.sentinels_executed for s in sentinels) and not any("sentinel" in r for r in levels["R"].incomplete),
            "detail": f"{len(sentinels)} sentinel(s) required in R_fwd, X and G",
        },
        {"id": "I-4", "ok": quiescent, "detail": "target and canary exited on their own before S1" if quiescent else "quiescence not established"},
        {"id": "I-5", "ok": not manifest_problems, "detail": "manifest verifies" if not manifest_problems else "; ".join(manifest_problems)},
    ]
    return {
        "schema": SCHEMA_VERDICT,
        "case_id": exp.case_id,
        "kind": exp.kind,
        "target": exp.target_id,
        "forward_contract": exp.contract,
        "strict_latent": strict_latent,
        "verdict": overall,
        "levels": {name: {**level.to_json(strict_latent), "verdict": verdicts[name]} for name, level in levels.items()},
        "confirmed_classes": confirmed,
        "latent_classes": latent,
        "exploitable_with": decoders,
        "warnings": [f.to_json() for f in findings if f.status == WARNING],
        "notes": [f.to_json() for f in findings if f.status == NOTE],
        "advisory": [f.to_json() for f in advisory],
        "preconditions": preconditions,
        "observed": {
            "tap_instances": l1.tap_instances,
            "frames_forwarded": l1.frames_delivered,
            "frames_emitted_but_undelivered": l1.frames_undelivered,
            "bytes_forwarded": l1.bytes_forwarded,
            "exec_instances": l2.exec_instances,
            "executions": sum(l2.executed.values()),
        },
        "evidence": {"manifest_sha256": manifest_digest(run_dir)},
        "residual_risk": RESIDUAL_RISK,
    }
