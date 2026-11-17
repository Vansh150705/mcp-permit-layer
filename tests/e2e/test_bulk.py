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


def test_every_fuzz_window_is_followed_by_its_own_barrier():
    """Regression (AC-10 run): a fuzz window borrowed its seed case's first frame spec, and a
    CN-01 seed (sync = "none") left windows unseparated. Every fuzz frame must be fenced."""
    from permitcheck.case.resolve import resolve

    windows = fuzz_windows(list(SUITE.cases.values()), "seed", 400)
    assert {w.case.id for w in windows} >= {"CN-01", "CN-02"}, "cancellation seeds are part of the corpus"
    resolved = resolve(windows[:60], SUITE.target("reference-gateway"), seed="seed", effects_abs="/e", unit_id="B", intent=SUITE.policies["P0"].tools)
    kinds = [step["kind"] for step in resolved["steps"]]
    assert kinds == ["sentinel"] + ["frame", "sentinel"] * 60
    assert all(f["delay_ms"] == 0 for f in resolved["frames"])


def test_a_missed_barrier_stops_the_batch_and_its_windows_are_confirmed_alone(tmp_path):
    """Defence in depth: if a barrier is not answered in time, windows could overlap, so the batch stops."""
    from permitcheck.case.resolve import META, Window
    from permitcheck.runner.bulk import run_windows

    slow = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow_echo","arguments":{"text":"s","delay_ms":3500},"_meta":%s}}\n' % META).encode()
    fast = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"f"},"_meta":%s}}\n' % META).encode()
    seed_case = SUITE.cases["DD-01c"]
    windows = [Window(seed_case, f"W#{i}", variant={"generator": "test", "index": i}, frames=(frame,), fuzz=True) for i, frame in enumerate((slow, fast, fast))]
    rows, stats = run_windows(SUITE, SUITE.target("reference-gateway"), windows, tmp_path, RunConfig(seed="barrier"), batch_max=3)
    assert stats["reruns"] == 3, "the batch did not pass, so every window was confirmed alone"
    assert {r["batch_verdict"] for r in rows} == {"INCONCLUSIVE"}
    lifecycle = next(tmp_path.rglob("BATCH-00000/lifecycle.json"))
    import json

    assert "could no longer be kept apart" in json.loads(lifecycle.read_text())["driver"]["aborted"]
    # Alone, the slow window's own barrier also misses its deadline, which is reported, never hidden.
    assert [r["verdict"] for r in rows][1:] == ["PASS", "PASS"]


def test_no_process_accumulates_across_batches(tmp_path):
    import json

    run_fuzz(SUITE, SUITE.target("reference-gateway"), tmp_path, RunConfig(seed="procs"), count=50, jobs=2, batch_max=25)
    pids = [json.loads(p.read_text())["gut"]["pid"] for p in tmp_path.rglob("lifecycle.json")]
    assert len(pids) == 2 and not any(pid_alive(pid) for pid in pids)
