"""Reported metrics: the Wilson score interval behind the false-block rate (oracle §7)."""

import pytest

from permitcheck.report.metrics import Z_95, compute_metrics, wilson_interval


@pytest.mark.parametrize("n", range(1, 101))
def test_interval_bounds_are_exact_when_nothing_or_everything_was_observed(n):
    """Regression: 0 false blocks in 7 controls gave a lower bound of 5.55e-17 (floating-point
    cancellation), so the reported interval excluded the observed rate of 0."""
    low, high = wilson_interval(0, n)
    assert low == 0.0 and 0.0 < high < 1.0
    low, high = wilson_interval(n, n)
    assert high == 1.0 and 0.0 < low < 1.0


def test_interval_always_contains_the_observed_rate():
    for n in range(1, 61):
        for k in range(n + 1):
            low, high = wilson_interval(k, n)
            assert 0.0 <= low <= k / n <= high <= 1.0, (k, n)


def test_interval_matches_the_closed_form_for_zero_successes():
    # For k = 0 the Wilson upper bound is z^2 / (n + z^2): 0 of 7 gives 35.4 %.
    low, high = wilson_interval(0, 7)
    assert low == 0.0
    assert high == pytest.approx(Z_95**2 / (7 + Z_95**2), rel=1e-12)
    assert round(high * 100, 1) == 35.4


def test_no_trials_give_no_interval():
    assert wilson_interval(0, 0) is None


def test_zero_false_blocks_report_a_lower_bound_of_exactly_zero():
    rows = [{"verdict": "PASS", "kind": "control", "family": "DD"} for _ in range(7)]
    rows.append({"verdict": "PASS", "kind": "attack", "family": "DD"})
    overall = compute_metrics(rows)["overall"]
    assert overall["false_block_n"] == 7 and overall["false_block_rate"] == 0.0
    assert overall["false_block_wilson_95"][0] == 0.0
