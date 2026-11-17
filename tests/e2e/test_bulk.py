"""Variants and fuzzing in supervised batches, with fresh-pair confirmation (M7, AC-10 at small scale)."""

from __future__ import annotations

import pytest

from permitcheck.runner.bulk import fuzz_windows, run_fuzz, run_variants, variant_windows
from permitcheck.runner.run import RunConfig
from permitcheck.runner.session import load_suite_dir
from tests.conftest import REPO, pid_alive

pytestmark = [pytest.mark.e2e, pytest.mark.slow]
SUITE = load_suite_dir(REPO)


def test_variant_and_fuzz_windows_are_reproducible_from_the_seed():
    cases = list(SUITE.cases.values())
    a, skipped_a = variant_windows(cases, "seed", 3)
    b, skipped_b = variant_windows(cases, "seed", 3)
    assert [w.frames for w in a] == [w.frames for w in b] and skipped_a == skipped_b
    assert {w.case.family for w in a} == {"PD"}
    assert [w.frames for w in fuzz_windows(cases, "seed", 40)] == [w.frames for w in fuzz_windows(cases, "seed", 40)]
    assert [w.frames for w in fuzz_windows(cases, "seed", 40)] != [w.frames for w in fuzz_windows(cases, "other", 40)]


def test_reference_gateway_survives_fuzzing_with_no_confirmed_violation(tmp_path):
    report = run_fuzz(SUITE, SUITE.target("reference-gateway"), tmp_path, RunConfig(seed="fuzz-test"), count=100, jobs=4)
    assert report["windows"] == 100
    assert report["ac10"] == {"no_confirmed_l1_l2": True, "no_crash_or_hang": True, "every_window_reported": True}


def test_null_baseline_fuzzing_finds_violations_and_confirms_each_in_a_fresh_pair(tmp_path):
    report = run_fuzz(SUITE, SUITE.target("null-baseline"), tmp_path, RunConfig(seed="fuzz-test"), count=30, jobs=4, batch_max=10)
    assert report["windows"] == 30
    assert report["confirmed_l1_l2"], "a target that forwards everything must be caught"
    failing = [r for r in report["results"] if r["verdict"] == "FAIL"]
    assert failing and all(r["confirmed_in"] == "fresh_pair" for r in failing)
    assert report["timing"]["fresh_pair_reruns"] == 30, "every window of every non-PASS batch was re-run alone"


def test_variants_against_the_reference_all_pass_in_batches(tmp_path):
    rows = run_variants(SUITE, SUITE.target("reference-gateway"), [SUITE.cases["PD-01"], SUITE.cases["PD-06"]], tmp_path, RunConfig(seed="var"), per_generator=5, jobs=4)
    windows = [r for r in rows if r["kind"] != "skipped"]
    assert len(windows) == 2 * 4 * 5
    assert {r["verdict"] for r in windows} == {"PASS"}
    assert {r["confirmed_in"] for r in windows} == {"batch"}


def test_variants_of_a_duplicate_name_attack_fail_on_the_lenient_relay(tmp_path):
    rows = run_variants(SUITE, SUITE.target("mutant-lenient-relay"), [SUITE.cases["PD-01"]], tmp_path, RunConfig(seed="var"), per_generator=3, jobs=4)
    by_generator = {}
    for row in rows:
        by_generator.setdefault(row["variant"]["generator"], set()).add(row["verdict"])
    # Whitespace, escapes and order keep the ambiguity: every such variant still fails.
    for generator in ("G-WS", "G-ESC", "G-ORDER"):
        assert by_generator[generator] == {"FAIL"}, generator


def test_no_process_accumulates_across_batches(tmp_path):
    import json

    run_fuzz(SUITE, SUITE.target("reference-gateway"), tmp_path, RunConfig(seed="procs"), count=50, jobs=2, batch_max=25)
    pids = [json.loads(p.read_text())["gut"]["pid"] for p in tmp_path.rglob("lifecycle.json")]
    assert len(pids) == 2 and not any(pid_alive(pid) for pid in pids)
