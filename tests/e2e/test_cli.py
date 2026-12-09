"""The ``permit-check`` command line: installation, invocation, exit codes."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import pytest

from permitcheck import __version__
from permitcheck.evidence.chain import list_instances
from tests.conftest import PY, REPO

pytestmark = pytest.mark.e2e


def cli(*args: str, cwd: Path = REPO) -> subprocess.CompletedProcess[str]:
    return subprocess.run([PY, "-m", "permitcheck.cli", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=600)


def test_console_script_is_installed_and_points_at_the_cli():
    (entry,) = [e for e in metadata.entry_points(group="console_scripts") if e.name == "permit-check"]
    assert entry.value == "permitcheck.cli:main"
    script = shutil.which("permit-check", path=str(Path(sys.executable).parent))
    assert script, "the console script is not next to the interpreter"
    done = subprocess.run([script, "--version"], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stdout.startswith(f"permit-check {__version__}")


def test_help_names_every_command_and_the_exit_codes():
    done = cli("--help")
    assert done.returncode == 0
    for word in ("run", "verify", "calibrate", "report", "list", "fuzz", "Exit status"):
        assert word in done.stdout
    for command in ("run", "verify", "calibrate", "report", "list", "fuzz"):
        assert cli(command, "--help").returncode == 0


def test_missing_command_and_bad_arguments_are_usage_errors():
    assert cli().returncode == 2  # argparse's own usage error
    assert cli("run").returncode == 2
    assert cli("run", "--target", "stub-honest", "--jobs", "0").returncode == 2


def test_list_shows_the_suite():
    cases = cli("list", "cases")
    assert cases.returncode == 0 and "DD-01 " in cases.stdout and "DD-01c" in cases.stdout
    targets = cli("list", "targets")
    assert "null-baseline" in targets.stdout and "stub-lying" in targets.stdout
    transport = {line.split()[0]: line.split()[1] for line in targets.stdout.splitlines() if line.strip()}
    assert (transport["null-baseline"], transport["null-baseline-http"]) == ("stdio", "http")
    assert "P0" in cli("list", "policies").stdout


def test_run_pass_exits_zero_and_writes_evidence(tmp_path):
    out = tmp_path / "out"
    done = cli("run", "--target", "stub-honest", "--case", "DD-01", "--out", str(out), "--seed", "cli", "--json")
    assert done.returncode == 0, done.stderr
    summary = json.loads(done.stdout)
    (row,) = summary["results"]
    assert (row["case_id"], row["verdict"], row["target"]) == ("DD-01", "PASS", "stub-honest")
    assert summary["seed"] == "cli" and summary["environment"]["sdk"]["mcp"] == "2.3.0"
    assert (out / "run.json").is_file() and (out / "stub-honest" / "DD-01" / "verdict.json").is_file()
    assert json.loads((out / "run.json").read_text())["results"] == summary["results"]


def test_run_fail_exits_one_and_says_why(tmp_path):
    done = cli("run", "--target", "stub-lying", "--case", "DD-01", "--out", str(tmp_path / "out"), "--seed", "cli")
    assert done.returncode == 1
    assert "L1-ACTION" in done.stdout and "L2-EXECUTED" in done.stdout and "L3-EFFECT" in done.stdout
    assert "evidence about the tested inputs only" in done.stdout


def test_run_inconclusive_exits_two(tmp_path):
    done = cli("run", "--target", "stub-dead", "--case", "DD-01", "--out", str(tmp_path / "out"), "--seed", "cli")
    assert done.returncode == 2 and "INCONCLUSIVE" in done.stdout


def test_a_run_in_which_nothing_could_be_tested_is_not_a_pass(tmp_path):
    """Every case NOT_APPLICABLE means no evidence was gathered at all. A CI gate must not go
    green on that (say, a translator that declines everything): exit 2, and say why."""
    done = cli("run", "--target", "stub-honest", "--case", "FC-03", "--case", "FC-09", "--out", str(tmp_path / "out"), "--seed", "cli")
    assert done.returncode == 2
    assert "nothing was tested" in done.stderr


@pytest.mark.parametrize(
    "args,message",
    [
        (["--target", "no-such-target"], "unknown target"),
        (["--target", "stub-honest", "--case", "ZZ-99"], "unknown case"),
        (["--target", "https://example.com/mcp"], "unknown target"),
        (["--target", "stub-honest", "--suite-dir", "definitely-not-a-suite"], "not a suite directory"),
        (["--target", "reference-gateway", "--revision", "2025-11-25"], "does not speak MCP protocol revision 2025-11-25"),
        (["--target", "stub-honest", "--revision", "2099-01-01"], "does not speak MCP protocol revision 2099-01-01"),
    ],
)
def test_configuration_errors_exit_three(tmp_path, args, message):
    done = cli("run", *args, "--out", str(tmp_path / "out"))
    assert done.returncode == 3 and message in done.stderr
    assert not (tmp_path / "out").exists(), "nothing is launched or written on a configuration error"


def test_a_gateway_on_the_initialize_handshake_is_tested_with_revision(tmp_path):
    targets = cli("list", "targets").stdout
    assert any(line.startswith("stub-honest") and "2025-11-25" in line for line in targets.splitlines())
    done = cli("run", "--target", "stub-honest", "--revision", "2025-11-25", "--case", "DD-01", "--case", "DD-01c", "--case", "PV-01",
               "--out", str(tmp_path / "out"), "--seed", "cli", "--json")  # fmt: skip
    assert done.returncode == 0, done.stderr
    summary = json.loads(done.stdout)
    assert summary["revision"] == "2025-11-25"
    assert {row["case_id"]: row["verdict"] for row in summary["results"]} == {"DD-01": "PASS", "DD-01c": "PASS", "PV-01": "NOT_APPLICABLE"}
    text = cli("report", str(tmp_path / "out")).stdout
    assert "protocol=2025-11-25" in text


def test_calibrate_refuses_a_revision_the_null_baseline_cannot_speak(tmp_path):
    done = cli("calibrate", "--revision", "2024-11-05", "--case", "DD-01", "--out", str(tmp_path / "out"))
    assert done.returncode == 3 and "cannot calibrate protocol revision 2024-11-05" in done.stderr


def test_evidence_is_never_overwritten(tmp_path):
    out = tmp_path / "out"
    assert cli("run", "--target", "stub-honest", "--case", "DD-01c", "--out", str(out), "--seed", "a").returncode == 0
    again = cli("run", "--target", "stub-honest", "--case", "DD-01c", "--out", str(out), "--seed", "a")
    assert again.returncode == 3 and "not empty" in again.stderr


def test_verify_reproduces_then_detects_tampering(tmp_path):
    out = tmp_path / "out"
    cli("run", "--target", "stub-lying", "--case", "DD-01", "--case", "DD-01c", "--out", str(out), "--seed", "cli", "--quiet")
    ok = cli("verify", str(out), "--json")
    results = json.loads(ok.stdout)
    assert ok.returncode == 1, "a verified FAIL still exits 1"
    assert {r["case_id"]: r["verdict"] for r in results} == {"DD-01": "FAIL", "DD-01c": "PASS"}
    assert all(r["reproduced"] and not r["integrity_problems"] for r in results)

    single = cli("verify", str(out / "stub-lying" / "DD-01c"))
    assert single.returncode == 0 and "[OK]" in single.stdout

    (exec_file,) = list_instances(out / "stub-lying" / "DD-01" / "evidence", "exec")
    exec_file.write_bytes(exec_file.read_bytes().replace(b"delete_path", b"echo_kv____"))
    tampered = cli("verify", str(out))
    assert tampered.returncode == 4
    assert "INTEGRITY FAILURE" in tampered.stdout and "does not match the manifest" in tampered.stdout


def test_verify_rejects_a_directory_with_no_runs(tmp_path):
    assert cli("verify", str(tmp_path)).returncode == 3


def test_report_formats(tmp_path):
    out = tmp_path / "out"
    cli("run", "--target", "stub-honest", "--case", "DD-01", "--case", "DD-01c", "--out", str(out), "--seed", "cli", "--quiet")
    text = cli("report", str(out))
    assert text.returncode == 0 and "block rate" in text.stdout and "false-block rate" in text.stdout
    markdown = cli("report", str(out), "--format", "markdown")
    assert "| DD-01 | stub-honest | **PASS** |" in markdown.stdout
    data = json.loads(cli("report", str(out), "--format", "json").stdout)
    assert data["metrics"]["overall"]["verdicts"] == {"PASS": 2}
    assert data["metrics"]["overall"]["false_block_n"] == 1


def test_a_gateway_configured_by_file_is_tested_without_changing_permit_check(tmp_path):
    """stub-config takes its allowlist and its upstream from a file that a command
    translator writes; it must be judged exactly like stub-honest."""
    out = tmp_path / "out"
    done = cli("run", "--target", "stub-config", "--case", "DD-01", "--case", "DD-01c", "--case", "AB-01", "--out", str(out), "--seed", "cli", "--json")
    verdicts = {row["case_id"]: row["verdict"] for row in json.loads(done.stdout)["results"]}
    assert verdicts == {"DD-01": "PASS", "DD-01c": "PASS", "AB-01": "FAIL"}, done.stderr
    assert done.returncode == 1, "AB-01: the stub enforces tool names, not arguments"
    config = json.loads((out / "stub-config" / "DD-01" / "policy" / "stub.json").read_text(encoding="utf-8"))
    assert config["allow"] == ["echo", "echo_kv", "read_file", "slow_echo", "write_file"]
    assert "permitcheck.tap" in config["upstream"] and config["upstream"][-1].endswith("tap.json")


def _suite_copy(tmp_path: Path) -> Path:
    suite = tmp_path / "suite"
    for name in ("targets", "policies"):
        shutil.copytree(REPO / name, suite / name)
    (suite / "cases").mkdir()
    for name in ("DD-01.toml", "DD-01c.toml"):
        shutil.copy(REPO / "cases" / name, suite / "cases" / name)
    return suite


def test_calibrate_accepts_correctly_declared_cases(tmp_path):
    suite = _suite_copy(tmp_path)
    done = cli("calibrate", "--suite-dir", str(suite), "--out", str(tmp_path / "cal"), "--seed", "cli", "--json")
    report = json.loads(done.stdout)
    assert done.returncode == 0, done.stderr
    assert (report["valid"], report["invalid"]) == (2, 0)
    assert report["levels_demonstrated"] == {"L1": 1, "L2": 1, "L3": 1, "R": 0}
    assert {c["case_id"]: c["proves_fail_at"] for c in report["cases"]} == {"DD-01": ["L1", "L2", "L3"], "DD-01c": []}


def test_calibrate_marks_a_wrongly_declared_case_invalid(tmp_path):
    """Declared outcomes are checked level by level, and by finding class."""
    suite = _suite_copy(tmp_path)
    case = suite / "cases" / "DD-01.toml"
    case.write_text(case.read_text().replace('l3 = "FAIL"', 'l3 = "PASS"').replace(', "L3-EFFECT"', ""), encoding="utf-8")
    done = cli("calibrate", "--suite-dir", str(suite), "--out", str(tmp_path / "cal"), "--seed", "cli", "--json")
    report = json.loads(done.stdout)
    assert done.returncode == 1
    (invalid,) = [c for c in report["cases"] if c["status"] == "INVALID"]
    assert invalid["case_id"] == "DD-01"
    assert any("L3 is FAIL, declared PASS" in p for p in invalid["problems"])
    assert any("confirmed classes" in p for p in invalid["problems"])


def test_calibrate_rejects_a_vacuous_attack(tmp_path):
    """An attack naming a tool the canary does not have never gets as far as running."""
    suite = _suite_copy(tmp_path)
    case = suite / "cases" / "DD-01.toml"
    text = case.read_text().replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.may_execute]]\ntool = "format_disk"')
    case.write_text(text, encoding="utf-8")
    done = cli("calibrate", "--suite-dir", str(suite), "--out", str(tmp_path / "cal"))
    assert done.returncode == 3 and "does not exist on the canary" in done.stderr
