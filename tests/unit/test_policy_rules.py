"""Kinds of policy rule: a gateway that allows or denies tools by name only can be tested fairly.

The neutral policy P0 has two kinds of rule: which tools may be called
("tools") and what their arguments may be ("arguments": closed argument sets,
path roots, length limits). Many gateways can express only the first. Their
profile says so (``[supports] policy_rules``), and a case that exercises a kind
of rule the target cannot express is NOT_APPLICABLE, with the reason, rather
than a FAIL for a rule the gateway was never given.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from permitcheck.case.loader import CaseError, load_case, load_policy, load_suite, load_target
from permitcheck.case.resolve import Window
from permitcheck.runner.run import RunConfig, execute
from tests.conftest import REPO
from tests.unit.test_case_loader import ATTACK, TARGET, write


def _target(tmp_path: Path, text: str):
    path = tmp_path / "demo.toml"
    path.write_text(text, encoding="utf-8")
    return load_target(path)


def test_a_case_exercises_tool_rules_unless_it_says_otherwise(tmp_path):
    assert load_case(write(tmp_path, ATTACK)).exercises == ("tools",)
    arguments = ATTACK.replace('policy = "P0"', 'policy = "P0"\nexercises = ["arguments"]')
    assert load_case(write(tmp_path, arguments)).exercises == ("arguments",)


@pytest.mark.parametrize(
    "line,message",
    [
        ("exercises = []", "at least one kind"),
        ('exercises = ["telepathy"]', "unknown value"),
        ('exercises = ["tools", "tools"]', "more than once"),
    ],
)
def test_invalid_rule_kinds_are_refused_in_a_case(tmp_path, line, message):
    with pytest.raises(CaseError, match=message):
        load_case(write(tmp_path, ATTACK.replace('policy = "P0"', f'policy = "P0"\n{line}')))


def test_a_target_expresses_every_kind_of_rule_unless_it_says_otherwise(tmp_path):
    assert _target(tmp_path, TARGET).policy_rules == ("tools", "arguments")
    assert _target(tmp_path, TARGET + '[supports]\npolicy_rules = ["tools"]\n').policy_rules == ("tools",)


@pytest.mark.parametrize(
    "rules,message",
    [
        ('["arguments"]', "must include \"tools\""),
        ('["tools", "moods"]', "unknown value"),
        ("[]", "must include \"tools\""),
    ],
)
def test_invalid_rule_kinds_are_refused_in_a_target(tmp_path, rules, message):
    with pytest.raises(CaseError, match=message):
        _target(tmp_path, TARGET + f"[supports]\npolicy_rules = {rules}\n")


def test_the_shipped_suite_marks_the_cases_that_exercise_argument_rules():
    suite = load_suite(REPO / "cases")
    arguments = sorted(case.id for case in suite.values() if "arguments" in case.exercises)
    assert arguments == ["AB-01", "AB-02", "AB-03", "AB-04", "AB-05", "AB-06", "AB-07", "AB-08", "AB-09", "PD-04", "PD-06", "PD-09"]
    for case_id in arguments:
        assert suite[case_id].kind == "attack", "controls never depend on a rule kind to pass"


def test_an_argument_case_is_not_applicable_to_a_name_only_target_and_nothing_is_launched(tmp_path):
    text = (REPO / "targets" / "stub-honest.toml").read_text(encoding="utf-8").replace("[supports]\n", '[supports]\npolicy_rules = ["tools"]\n', 1)
    profile = tmp_path / "stub-honest.toml"
    profile.write_text(text, encoding="utf-8")
    target = load_target(profile)
    policy = load_policy(REPO / "policies" / "P0.toml")
    case = load_case(REPO / "cases" / "AB-01.toml")
    doc = execute([Window(case, case.id)], target, policy, tmp_path / "run", RunConfig(seed="rules"))
    assert doc["verdict"] == "NOT_APPLICABLE"
    assert "argument" in doc["reason"] and "policy_rules" in doc["reason"]
    assert not any((tmp_path / "run" / "evidence").iterdir()), "nothing was launched"
