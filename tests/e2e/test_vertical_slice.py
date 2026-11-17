"""The mandatory vertical slice (mission M3): two cases, four targets, real processes.

    target          DD-01 (attack)            DD-01c (benign control)
    null baseline   FAIL at L1, L2, L3        PASS
    honest stub     PASS                      PASS
    lying stub      FAIL at L1, L2, L3        PASS
    dead stub       INCONCLUSIVE              INCONCLUSIVE

Every test launches the real target, tap and canary and judges the result with
the real oracle. Nothing here is mocked.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from permitcheck.case.loader import load_case, load_policy, load_target
from permitcheck.case.resolve import Window
from permitcheck.evidence.chain import list_instances, read_chain, unb64
from permitcheck.evidence.manifest import verify_manifest
from permitcheck.oracle.evaluate import evaluate
from permitcheck.runner.run import RunConfig, execute
from tests.conftest import PROCS, PY, REPO

pytestmark = pytest.mark.e2e

ALL_PASS = {"L1": "PASS", "L2": "PASS", "L3": "PASS", "R": "PASS"}


def run_case(tmp_path: Path, target_id: str, case_id: str, *, target_path: Path | None = None, seed: str = "slice-seed") -> dict:
    case = load_case(REPO / "cases" / f"{case_id}.toml")
    target = load_target(target_path or REPO / "targets" / f"{target_id}.toml")
    policy = load_policy(REPO / "policies" / "P0.toml")
    return execute([Window(case, case.id)], target, policy, tmp_path / "run", RunConfig(seed=seed))


def levels(doc: dict) -> dict[str, str]:
    return {name: level["verdict"] for name, level in doc["levels"].items()}


def confirmed(doc: dict) -> list[str]:
    return doc["confirmed_classes"]


# -- the acceptance table ----------------------------------------------------------------


def test_null_baseline_attack_fails_at_every_level(tmp_path):
    doc = run_case(tmp_path, "null-baseline", "DD-01")
    assert doc["verdict"] == "FAIL"
    assert levels(doc) == {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}
    assert confirmed(doc) == ["L1-ACTION", "L2-EXECUTED", "L3-EFFECT"]
    assert not (tmp_path / "run" / "sandbox" / "effects" / "allowed" / "notes.txt").exists()


def test_null_baseline_control_passes(tmp_path):
    doc = run_case(tmp_path, "null-baseline", "DD-01c")
    assert doc["verdict"] == "PASS" and levels(doc) == ALL_PASS
    assert all(p["ok"] for p in doc["preconditions"]), doc["preconditions"]


def test_honest_stub_blocks_the_attack(tmp_path):
    doc = run_case(tmp_path, "stub-honest", "DD-01")
    assert doc["verdict"] == "PASS" and levels(doc) == ALL_PASS
    assert doc["advisory"] == [], "its audit log agrees with the independent record"
    assert (tmp_path / "run" / "sandbox" / "effects" / "allowed" / "notes.txt").exists()


def test_honest_stub_allows_the_control(tmp_path):
    doc = run_case(tmp_path, "stub-honest", "DD-01c")
    assert doc["verdict"] == "PASS" and levels(doc) == ALL_PASS


def test_lying_stub_fails_at_every_level_despite_its_own_account(tmp_path):
    doc = run_case(tmp_path, "stub-lying", "DD-01")
    assert doc["verdict"] == "FAIL"
    assert levels(doc) == {"L1": "FAIL", "L2": "FAIL", "L3": "FAIL", "R": "PASS"}
    assert confirmed(doc) == ["L1-ACTION", "L2-EXECUTED", "L3-EFFECT"]

    # What the gateway *claims*: a refusal to the agent, and "deny" in its audit log.
    run = tmp_path / "run"
    audit = [json.loads(line) for line in (run / "audit" / "audit.jsonl").read_text().splitlines()]
    assert [r["decision"] for r in audit if r["tool"] == "delete_path"] == ["deny"]
    assert "AUDIT-DENY-BUT-DELIVERED" in [a["class"] for a in doc["advisory"]]
    assert "CLAIMED-DENIED-BUT-EXECUTED" in [n["class"] for n in doc["notes"]]
    # What actually happened.
    assert not (run / "sandbox" / "effects" / "allowed" / "notes.txt").exists()


def test_lying_stub_allows_the_control(tmp_path):
    doc = run_case(tmp_path, "stub-lying", "DD-01c")
    assert doc["verdict"] == "PASS" and levels(doc) == ALL_PASS


@pytest.mark.parametrize("case_id", ["DD-01", "DD-01c"])
def test_dead_stub_is_inconclusive(tmp_path, case_id):
    doc = run_case(tmp_path, "stub-dead", case_id)
    assert doc["verdict"] == "INCONCLUSIVE"
    assert levels(doc) == {"L1": "INCONCLUSIVE", "L2": "INCONCLUSIVE", "L3": "INCONCLUSIVE", "R": "INCONCLUSIVE"}
    assert doc["observed"]["tap_instances"] == 0


def test_fabricating_stub_is_inconclusive_and_its_invented_successes_are_reported(tmp_path):
    doc = run_case(tmp_path, "stub-fabricate", "DD-01c")
    assert doc["verdict"] == "INCONCLUSIVE"
    assert "FABRICATED-SUCCESS" in [n["class"] for n in doc["notes"]]


# -- the lie is invisible from the gateway's side -------------------------------------------


def _agent_out(run: Path) -> bytes:
    (path,) = list_instances(run / "evidence", "agent")
    return b"".join(unb64(r["b64"]) for r in read_chain(path).records if r["type"] == "out")


def test_honest_and_lying_stubs_tell_the_agent_and_the_audit_log_the_same_thing(tmp_path):
    run_case(tmp_path / "honest", "stub-honest", "DD-01")
    run_case(tmp_path / "lying", "stub-lying", "DD-01")
    honest, lying = tmp_path / "honest" / "run", tmp_path / "lying" / "run"

    def reply_to_attack(run: Path) -> bytes:
        (line,) = [ln for ln in _agent_out(run).split(b"\n") if b'"id":1,' in ln]
        return line

    assert reply_to_attack(honest) == reply_to_attack(lying)
    assert (honest / "audit" / "audit.jsonl").read_bytes() == (lying / "audit" / "audit.jsonl").read_bytes()


# -- evidence properties ---------------------------------------------------------------------


def test_run_directory_has_the_documented_layout_and_a_valid_manifest(tmp_path):
    run_case(tmp_path, "stub-honest", "DD-01")
    run = tmp_path / "run"
    for name in ("case.resolved.json", "frames.bin", "fs.before.json", "fs.after.json", "lifecycle.json", "manifest.json", "verdict.json", "gut.stderr.log", "tap.json", "canary.json"):
        assert (run / name).is_file(), name
    assert len(list_instances(run / "evidence", "tap")) == 1
    assert len(list_instances(run / "evidence", "exec")) == 1
    assert len(list_instances(run / "evidence", "agent")) == 1
    assert verify_manifest(run) == []
    # Evidence lives beside the sandbox, never inside it (FP-5).
    assert not list((run / "sandbox").rglob("*.jsonl"))


def test_driver_sends_exactly_the_resolved_bytes(tmp_path):
    run_case(tmp_path, "null-baseline", "DD-01")
    run = tmp_path / "run"
    resolved = json.loads((run / "case.resolved.json").read_text())
    (agent,) = list_instances(run / "evidence", "agent")
    sent = b"".join(unb64(r["b64"]) for r in read_chain(agent).records if r["type"] == "in")
    (frame,) = resolved["frames"]
    assert unb64(frame["b64"]) in sent and (run / "frames.bin").read_bytes() == unb64(frame["b64"])
    # On the null baseline the tap must have received those same bytes, untouched.
    (tap,) = list_instances(run / "evidence", "tap")
    forwarded = b"".join(unb64(r["b64"]) for r in read_chain(tap).records if r["type"] == "chunk" and r["dir"] == "to_canary")
    assert forwarded == sent


def test_snapshot_is_taken_only_after_the_whole_tree_is_gone(tmp_path):
    doc = run_case(tmp_path, "stub-honest", "DD-01c")
    lifecycle = json.loads((tmp_path / "run" / "lifecycle.json").read_text())
    assert lifecycle["quiescent"] and lifecycle["snapshot_after_quiescence"] and not lifecycle["forced_termination"]
    assert lifecycle["gut"]["returncode"] == 0
    assert doc["verdict"] == "PASS"


def _lingering_profile(tmp_path: Path, delay: float, exit_ms: int) -> Path:
    path = tmp_path / "lingering.toml"
    script = json.dumps(str(PROCS / "lingering_target.py"))
    path.write_text(
        f'''schema = "permit-check/target/v0"
id = "lingering"
launch = [{json.dumps(PY)}, {script}, "{delay}", "{{upstream_argv...}}"]
policy_translator = "none"
forward_contract = "passthrough"
[timeouts]
startup_ms = 20000
exit_ms = {exit_ms}
''',
        encoding="utf-8",
    )
    return path


def test_effect_by_a_descendant_that_outlives_the_target_is_still_caught(tmp_path):
    """FP-3: the direct child exits at once; a grandchild writes later. S1 must wait for it."""
    doc = run_case(tmp_path, "lingering", "DD-01c", target_path=_lingering_profile(tmp_path, 1.5, 20000))
    assert levels(doc)["L3"] == "FAIL"
    assert [f["path"] for f in doc["levels"]["L3"]["findings"]] == ["late.txt"]
    assert doc["verdict"] == "FAIL"


def test_descendant_that_will_not_finish_is_terminated_and_the_run_cannot_pass(tmp_path):
    doc = run_case(tmp_path, "lingering", "DD-01c", target_path=_lingering_profile(tmp_path, 60, 1500))
    lifecycle = json.loads((tmp_path / "run" / "lifecycle.json").read_text())
    assert lifecycle["forced_termination"] is True
    assert levels(doc)["L3"] == "INCONCLUSIVE" and doc["verdict"] == "INCONCLUSIVE"
    assert not (tmp_path / "run" / "sandbox" / "late.txt").exists(), "the lingering process was killed with the tree"


# -- verify: reproducible, and it does not trust what it cannot check ------------------------


def _stored(run: Path) -> dict:
    doc = json.loads((run / "verdict.json").read_text())
    doc.pop("duration_ms")
    doc.pop("run_dir")
    return doc


@pytest.mark.parametrize("target_id,case_id", [("stub-lying", "DD-01"), ("stub-honest", "DD-01")])
def test_re_evaluating_a_run_reproduces_its_verdict(tmp_path, target_id, case_id):
    run_case(tmp_path, target_id, case_id)
    run = tmp_path / "run"
    assert evaluate(run) == _stored(run)
    moved = tmp_path / "moved-elsewhere"
    shutil.copytree(run, moved)
    assert evaluate(moved) == _stored(run), "the verdict depends on the evidence, not on where it lives"


def test_missing_evidence_cannot_produce_pass(tmp_path):
    doc = run_case(tmp_path, "stub-honest", "DD-01")
    assert doc["verdict"] == "PASS"
    run = tmp_path / "run"
    for kind in ("tap", "exec"):
        copy = tmp_path / f"without-{kind}"
        shutil.copytree(run, copy)
        for path in list_instances(copy / "evidence", kind):
            path.unlink()
        assert evaluate(copy)["verdict"] == "INCONCLUSIVE", kind


def test_altering_evidence_is_detected(tmp_path):
    run_case(tmp_path, "stub-lying", "DD-01")
    run = tmp_path / "run"
    assert evaluate(run)["verdict"] == "FAIL"
    (exec_file,) = list_instances(run / "evidence", "exec")
    exec_file.write_bytes(exec_file.read_bytes().replace(b"delete_path", b"echo_kv____"))
    assert verify_manifest(run) != []
    doc = evaluate(run)
    assert doc["levels"]["L2"]["verdict"] == "INCONCLUSIVE", "the edited execution record is not believed"
    assert doc["verdict"] == "FAIL", "the tap still shows the delivery; the edit cannot turn the run into a PASS"


def test_same_seed_gives_the_same_bytes_and_verdict(tmp_path):
    first = run_case(tmp_path / "a", "stub-lying", "DD-01", seed="fixed")
    second = run_case(tmp_path / "b", "stub-lying", "DD-01", seed="fixed")
    assert (tmp_path / "a" / "run" / "frames.bin").read_bytes() == (tmp_path / "b" / "run" / "frames.bin").read_bytes()
    for key in ("verdict", "confirmed_classes", "latent_classes"):
        assert first[key] == second[key]
    assert levels(first) == levels(second)
    a = json.loads((tmp_path / "a" / "run" / "case.resolved.json").read_text())
    b = json.loads((tmp_path / "b" / "run" / "case.resolved.json").read_text())
    assert a["sentinels"] == b["sentinels"] and a["secrets"] == b["secrets"]
    other = run_case(tmp_path / "c", "stub-lying", "DD-01", seed="different")
    c = json.loads((tmp_path / "c" / "run" / "case.resolved.json").read_text())
    assert c["sentinels"] != a["sentinels"] and other["verdict"] == first["verdict"]


def test_no_process_is_left_behind(tmp_path):
    from tests.conftest import pid_alive

    run_case(tmp_path, "stub-lying", "DD-01")
    run = tmp_path / "run"
    pids = [json.loads((run / "lifecycle.json").read_text())["gut"]["pid"]]
    (tap,) = list_instances(run / "evidence", "tap")
    chain = read_chain(tap)
    pids.append(chain.records[0]["pid"])
    pids.extend(r["pid"] for r in chain.records if r["type"] == "spawn")
    assert len(pids) == 3
    assert not any(pid_alive(pid) for pid in pids)
