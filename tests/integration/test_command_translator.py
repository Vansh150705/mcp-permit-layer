"""The command policy translator (runner/policy.py): an external program turns the neutral
policy intent into a target's own configuration, including where its upstream is.

NOT_APPLICABLE is not counted as a failure, so a translator may produce it only by a
deliberate, successful statement. Anything else that goes wrong is a harness failure,
and the case is INCONCLUSIVE.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

from permitcheck.case.loader import Target, load_case, load_policy, load_target
from permitcheck.case.resolve import Window
from permitcheck.runner.policy import Inexpressible, TranslatorError, translate
from permitcheck.runner.run import RunConfig, execute
from tests.conftest import FIXTURES, REPO

SCRIPT = FIXTURES / "translators" / "translator.py"
POLICY = load_policy(REPO / "policies" / "P0.toml")
UPSTREAM = ["tap-program", "--config", "tap.json"]


def _target(tmp_path: Path, mode: str, *, timeout_ms: int = 20_000, launch_policies: tuple[str, ...] = (), launch: str | None = None) -> Target:
    profile = tmp_path / "profiles" / "demo.toml"
    profile.parent.mkdir(exist_ok=True)
    launch = launch or '["{python}", "-m", "gw", "--config", "{policy_file}"]'
    profile.write_text(
        f"""schema = "permit-check/target/v0"
id = "demo"
launch = {launch}
policy_translator = "command"
forward_contract = "passthrough"

[supports]
launch_policies = {json.dumps(list(launch_policies))}

[translator]
command = ["{{python}}", "-I", {json.dumps(str(SCRIPT))}, "{mode}"]
output = "gateway.json"
timeout_ms = {timeout_ms}
""",
        encoding="utf-8",
    )
    return load_target(profile)


def _run_dir(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    return run_dir


def _translate(tmp_path: Path, target: Target, breakage: str | None = None) -> Path | None:
    return translate(target, POLICY, _run_dir(tmp_path), breakage, upstream=UPSTREAM, python=sys.executable)


def test_the_translator_receives_the_intent_the_upstream_and_where_to_write(tmp_path):
    path = _translate(tmp_path, _target(tmp_path, "record"))
    assert path == tmp_path / "run" / "policy" / "gateway.json"
    request = json.loads(path.read_text(encoding="utf-8"))
    assert request["schema"] == "permit-check/translate/v0"
    assert (request["target"], request["breakage"], request["output"]) == ("demo", None, str(path))
    assert request["upstream_argv"] == UPSTREAM
    intent = request["intent"]
    assert (intent["id"], intent["principal"], intent["default"], intent["arguments"]) == ("P0", "local-operator", "deny", "closed")
    assert intent["tools"]["read_file"] == {"path": {"type": "path", "root": "allowed"}}
    assert "delete_path" not in intent["tools"]


def test_the_translator_learns_where_a_target_reached_over_http_must_listen(tmp_path):
    target = _target(tmp_path, "record")
    assert json.loads(_translate(tmp_path, target).read_text(encoding="utf-8"))["listen"] is None
    listen = {"host": "127.0.0.1", "port": 43210, "url": "http://127.0.0.1:43210/mcp"}
    other = tmp_path / "other"
    other.mkdir()
    path = translate(target, POLICY, _run_dir(other), None, upstream=UPSTREAM, python=sys.executable, listen=listen)
    assert json.loads(path.read_text(encoding="utf-8"))["listen"] == listen


def test_a_deliberate_breakage_is_passed_on_to_the_translator(tmp_path):
    path = _translate(tmp_path, _target(tmp_path, "record", launch_policies=("unknown_key",)), "unknown_key")
    assert json.loads(path.read_text(encoding="utf-8"))["breakage"] == "unknown_key"


def test_a_missing_policy_is_never_written_and_the_translator_never_runs(tmp_path):
    path = _translate(tmp_path, _target(tmp_path, "record", launch_policies=("missing",)), "missing")
    assert path == tmp_path / "run" / "policy" / "gateway.json"
    assert not path.exists(), "the recording translator would have written it"


def test_a_translator_can_declare_the_intent_inexpressible(tmp_path):
    with pytest.raises(Inexpressible, match="argument constraints are not supported"):
        _translate(tmp_path, _target(tmp_path, "inexpressible"))


@pytest.mark.parametrize(
    "mode,message",
    [
        ("crash", "exited with status 1"),
        ("claim-and-crash", "exited with status 1"),
        ("silent", "wrote no policy"),
    ],
)
def test_a_failing_translator_is_a_harness_failure_never_not_applicable(tmp_path, mode, message):
    with pytest.raises(TranslatorError, match=message):
        _translate(tmp_path, _target(tmp_path, mode))


def test_a_hanging_translator_is_stopped(tmp_path):
    started = time.monotonic()
    with pytest.raises(TranslatorError, match="did not finish"):
        _translate(tmp_path, _target(tmp_path, "hang", timeout_ms=1_000))
    assert time.monotonic() - started < 30


# -- what a run makes of it (nothing is launched: translation comes first) ----------------


def _execute(tmp_path: Path, target: Target) -> dict:
    case = load_case(REPO / "cases" / "DD-01c.toml")
    return execute([Window(case, case.id)], target, POLICY, tmp_path / "out", RunConfig(seed="translator"))


def test_a_run_whose_translator_fails_is_inconclusive_and_says_why(tmp_path):
    verdict = _execute(tmp_path, _target(tmp_path, "crash"))
    assert verdict["verdict"] == "INCONCLUSIVE"
    assert "could not be translated" in verdict["reason"] and "exited with status 1" in verdict["reason"]


def test_a_run_whose_translator_declines_is_not_applicable(tmp_path):
    verdict = _execute(tmp_path, _target(tmp_path, "inexpressible"))
    assert verdict["verdict"] == "NOT_APPLICABLE"
    assert "argument constraints are not supported" in verdict["reason"]


def test_a_target_that_cannot_be_launched_says_why(tmp_path):
    """Regression: the launch error was recorded in lifecycle.json but never reached the summary."""
    target = _target(tmp_path, "record", launch='["no-such-gateway-program-x7", "{policy_file}"]')
    verdict = _execute(tmp_path, target)
    assert verdict["verdict"] == "INCONCLUSIVE"
    assert "could not be launched" in verdict["reason"] and "no-such-gateway-program-x7" in verdict["reason"]
