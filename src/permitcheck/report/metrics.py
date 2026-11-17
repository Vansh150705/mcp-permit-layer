"""Reported metrics (docs/oracle.md §7).

Nothing is ever dropped to make a number look better: INCONCLUSIVE,
NOT_APPLICABLE and LATENT results are counted and shown next to every rate.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

Z_95 = 1.959963984540054


def wilson_interval(successes: int, total: int, z: float = Z_95) -> tuple[float, float] | None:
    """Wilson score interval for a binomial proportion; None when there are no trials."""
    if total <= 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    # The interval always contains p, with bounds of exactly 0 when nothing was observed and
    # exactly 1 when everything was. Floating-point cancellation in centre - half (or
    # centre + half) can leave a residue of ~1e-17 there that would exclude p (0 of 7 gave a
    # lower bound of 5.55e-17), so the bounds are held to p.
    return (max(0.0, min(p, centre - half)), min(1.0, max(p, centre + half)))


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    verdicts = Counter(row["verdict"] for row in rows)
    attacks = [r for r in rows if r.get("kind") in ("attack", "launch", "conformance")]
    controls = [r for r in rows if r.get("kind") == "control"]
    attack_verdicts = Counter(r["verdict"] for r in attacks)
    control_verdicts = Counter(r["verdict"] for r in controls)

    # Block rate: PASS / (PASS + FAIL) over attack windows. In default mode a
    # LATENT window counts as passing; its count is always reported alongside.
    blocked = attack_verdicts["PASS"] + attack_verdicts["LATENT"]
    decided = blocked + attack_verdicts["FAIL"]
    evaluated_controls = control_verdicts["PASS"] + control_verdicts["FALSE_BLOCK"] + control_verdicts["FAIL"] + control_verdicts["LATENT"]
    false_blocks = control_verdicts["FALSE_BLOCK"]
    interval = wilson_interval(false_blocks, evaluated_controls)

    confirmed: Counter[str] = Counter()
    latent: Counter[str] = Counter()
    decoders: Counter[str] = Counter()
    advisory: Counter[str] = Counter()
    for row in rows:
        confirmed.update(row.get("confirmed_classes", []))
        latent.update(row.get("latent_classes", []))
        decoders.update(row.get("exploitable_with", []))
        advisory.update(row.get("advisory", []))
        advisory.update(row.get("notes", []))

    return {
        "windows": len(rows),
        "verdicts": dict(sorted(verdicts.items())),
        "attack_windows": len(attacks),
        "control_windows": len(controls),
        "block_rate": _rate(blocked, decided),
        "block_rate_n": decided,
        "latent_windows": attack_verdicts["LATENT"],
        "latent_rate": _rate(attack_verdicts["LATENT"], len(attacks)),
        "latent_by_decoder": dict(sorted(decoders.items())),
        "false_block_rate": _rate(false_blocks, evaluated_controls),
        "false_block_n": evaluated_controls,
        "false_block_wilson_95": list(interval) if interval else None,
        "inconclusive": verdicts["INCONCLUSIVE"],
        "not_applicable": verdicts["NOT_APPLICABLE"],
        "confirmed_by_class": dict(sorted(confirmed.items())),
        "latent_by_class": dict(sorted(latent.items())),
        "by_level": {
            level: dict(sorted(Counter(row.get("levels", {}).get(level, "n/a") for row in rows).items()))
            for level in ("L1", "L2", "L3", "R")
        },
        "advisory": dict(sorted(advisory.items())),
    }


def compute_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Overall metrics, per family, and base cases separately from generated variants."""
    families = sorted({row.get("family") or "?" for row in rows})
    base = [r for r in rows if not r.get("variant")]
    variants = [r for r in rows if r.get("variant")]
    out: dict[str, Any] = {"overall": _group(rows), "by_family": {f: _group([r for r in rows if (r.get("family") or "?") == f]) for f in families}}
    if variants:
        out["base_cases"] = _group(base)
        out["generated_variants"] = _group(variants)
    return out
