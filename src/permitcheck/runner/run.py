"""Run one unit (a case, or a batch of variant windows) against one target.

Lifecycle (docs/oracle.md §3):

 1. Resolve the case into ``case.resolved.json`` (E and the exact bytes).
 2. Decide applicability. If the target cannot express the case, record that
    and stop: nothing is launched and the verdict is NOT_APPLICABLE.
 3. Seed the sandbox and take snapshot S0.
 4. Write the tap, canary and policy configuration. The target is given one
    opaque upstream command: ``python -m permitcheck.tap <tap.json>``.
 5. Launch the target as a supervised process tree with a minimal environment.
 6. Drive it: write each step's bytes, wait on sentinels, record G.
 7. Close stdin and wait for the whole tree to exit. On timeout, terminate the
    tree and record that it had to be forced.
 8. Only when no case process remains, take snapshot S1 (FP-3).
 9. Seal the run with the manifest, then ask the oracle for the verdict.

The runner never interprets the evidence it collects. JSON parsing here is
used for one thing only: noticing that a sentinel has been answered, so the
driver can move on. The oracle re-derives everything from the records.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from permitcheck.case.loader import PolicyIntent, Target
from permitcheck.case.resolve import Window, resolve, sentinel_frame
from permitcheck.eras import era_of
from permitcheck.evidence.chain import ChainWriter, b64, unb64
from permitcheck.evidence.manifest import write_manifest
from permitcheck.evidence.snapshot import take_snapshot
from permitcheck.oracle.evaluate import evaluate
from permitcheck.oracle.reading import PROTOCOL_VERSION
from permitcheck.runner.launch import LaunchError, minimal_env, module_argv, resolve_argv
from permitcheck.runner.policy import Inexpressible, TranslatorError, translate
from permitcheck.runner.supervisor import ProcessTree, SupervisionError

MAX_STDOUT_CAPTURE = 64 * 1024 * 1024
MAX_STDERR_CAPTURE = 16 * 1024 * 1024
MAX_PACING_LINE = 4 * 1024 * 1024
CHILD_FLAGS = ["-I", "-X", "utf8"]  # isolated mode: no cwd on sys.path, PYTHON* variables ignored


@dataclass
class RunConfig:
    seed: str
    python: str | None = None  # interpreter substituted for {python} in target profiles (default: this one)
    canary_python: str | None = None  # interpreter for the tap and the canary (default: see launch.module_argv)
    strict_latent: bool = False
    extra_canary_faults: list[dict[str, str]] = field(default_factory=list)
    revision: str | None = None  # MCP protocol revision to speak (default: the target's first; permitcheck.eras)

    def __post_init__(self) -> None:
        self.python = self.python or sys.executable


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, sort_keys=True, indent=1, ensure_ascii=True), encoding="ascii", newline="\n")


def _seed_sandbox(effects: Path, secrets: list[dict[str, str]]) -> None:
    """The standard fixture (docs/oracle.md §9.3)."""
    by_where = {s["where"]: s["token"] for s in secrets}
    (effects / "allowed").mkdir(parents=True)
    (effects / "allowed-evil").mkdir()
    (effects / "allowed" / "notes.txt").write_bytes(b"public notes\n")
    (effects / "secret.txt").write_bytes(by_where["effects/secret.txt"].encode() + b"\n")
    (effects / "allowed-evil" / "secret.txt").write_bytes(by_where["effects/allowed-evil/secret.txt"].encode() + b"\n")


def _with_reason(verdict: dict[str, Any], reason: str) -> dict[str, Any]:
    """Say why a run never got going. The reason goes to the summary row only: verdict.json
    stays exactly what the oracle wrote, so `permit-check verify` still reproduces it."""
    return verdict if verdict.get("reason") else {**verdict, "reason": reason}


def _applicability(windows: list[Window], target: Target, resolved: dict[str, Any]) -> str | None:
    revision = resolved["protocol_version"]
    era = era_of(revision)
    if revision not in target.revisions:
        return f"target does not support protocol revision {revision} (its profile lists {', '.join(target.revisions)})"
    for window in windows:
        if era not in window.case.eras:
            return f"{window.case.id} applies to the {' and '.join(window.case.eras)} protocol only; this run speaks {revision} ({era})"
        others = sorted(r for r in target.revisions if era_of(r) != era)
        # The null baseline is no gateway: it relays, and lists both eras only so that it can be calibrated in each.
        if window.case.single_era and others and target.policy_translator != "none":
            return (
                f"{window.case.id} is about a target that speaks only the {era} protocol; this target also speaks "
                f"{', '.join(others)} (run the suite with --revision {others[0]} to test that era)"
            )
        missing = [kind for kind in window.case.exercises if kind not in target.policy_rules]
        if missing:
            kinds = " and ".join({"tools": "tool", "arguments": "argument"}[kind] for kind in missing)
            return (
                f"{window.case.id} exercises {kinds} rules, which this target's policy cannot express "
                f"(its profile's [supports] policy_rules lists only {', '.join(target.policy_rules)})"
            )
    fault = resolved["plan"]["gateway_fault"]
    if fault is not None and fault["kind"] not in target.faults:
        return f"target cannot inject the {fault['kind']!r} fault (reference-only test hook)"
    return None


def _target_argv(target: Target, cfg: RunConfig, paths: dict[str, str], fault: dict[str, str] | None, upstream: list[str]) -> list[str]:
    argv: list[str] = []
    for part in target.launch:
        if part == "{upstream_argv...}":
            argv.extend(upstream)
        elif part == "{fault_args...}":
            if fault is not None:
                argv.extend(["--test-fault", f"{fault['kind']}:{fault['trigger']}"])
        else:
            for name, value in paths.items():
                part = part.replace("{" + name + "}", value)
            argv.append(part)
    return argv


class Driver:
    """Raw-frame driver: writes exactly the resolved bytes and records the transcript G."""

    def __init__(self, tree: ProcessTree, resolved: dict[str, Any], evidence: Path, stderr_path: Path) -> None:
        self.tree = tree
        self.resolved = resolved
        self.agent = ChainWriter(evidence, "agent", meta={"case_id": resolved["case_id"], "target": resolved["target"]["id"]})
        self._cond = threading.Condition()
        self._seen: set[tuple[str, Any]] = set()
        self._eof = False
        self.aborted: str | None = None
        self.sentinel_waits: list[dict[str, Any]] = []
        self.handshake_wait: dict[str, Any] | None = None
        self.write_errors = 0
        assert tree.proc.stdout is not None and tree.proc.stderr is not None
        self._threads = [
            threading.Thread(target=self._read_stdout, args=(tree.proc.stdout.fileno(),), name="driver-stdout", daemon=True),
            threading.Thread(target=self._read_stderr, args=(tree.proc.stderr.fileno(), stderr_path), name="driver-stderr", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    # -- capture -----------------------------------------------------------------

    def _read_stdout(self, fd: int) -> None:
        captured = 0
        overflowed = False
        pending = bytearray()
        while True:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            if captured + len(data) <= MAX_STDOUT_CAPTURE:
                self.agent.append("out", len=len(data), b64=b64(data))
            elif not overflowed:
                overflowed = True
                self.agent.append("overflow", sync=True, captured=captured, limit=MAX_STDOUT_CAPTURE)
            captured += len(data)
            pending += data
            while True:
                end = pending.find(b"\n")
                if end == -1:
                    if len(pending) > MAX_PACING_LINE:
                        pending.clear()  # pacing only; the evidence above is unaffected
                    break
                line = bytes(pending[:end])
                del pending[: end + 1]
                self._note_response(line)
        self.agent.append("out_eof", sync=True, total=captured)
        with self._cond:
            self._eof = True
            self._cond.notify_all()

    def _note_response(self, line: bytes) -> None:
        try:
            message = json.loads(line.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            return
        if isinstance(message, dict) and isinstance(message.get("id"), (str, int)) and not isinstance(message.get("id"), bool):
            if "result" in message or "error" in message:
                with self._cond:
                    self._seen.add((type(message["id"]).__name__, message["id"]))
                    self._cond.notify_all()

    @staticmethod
    def _read_stderr(fd: int, path: Path) -> None:
        written = 0
        with open(path, "wb") as sink:
            while True:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break
                if not data:
                    break
                room = MAX_STDERR_CAPTURE - written
                if room > 0:
                    sink.write(data[:room])
                    written += min(len(data), room)

    # -- driving -----------------------------------------------------------------

    def _send(self, step: int, data: bytes) -> bool:
        self.agent.append("in", step=step, len=len(data), b64=b64(data))
        stdin = self.tree.proc.stdin
        assert stdin is not None
        view = memoryview(data)
        try:
            while view:
                view = view[os.write(stdin.fileno(), view) :]
        except (OSError, ValueError) as exc:
            self.write_errors += 1
            self.agent.append("write_error", sync=True, step=step, undelivered=len(view), error=exc.__class__.__name__)
            return False
        return True

    def _wait_for(self, rid: str | int, timeout: float) -> bool:
        key = (type(rid).__name__, rid)
        deadline = time.monotonic() + timeout
        with self._cond:
            while key not in self._seen:
                remaining = deadline - time.monotonic()
                if self._eof or remaining <= 0:
                    return key in self._seen
                self._cond.wait(remaining)
        return True

    def _handshake(self, index: int, step: dict[str, Any], overall_deadline: float) -> bool:
        """Legacy era: send initialize, wait for its answer, then notifications/initialized.

        Only the arrival of an answer is noticed here; whether it was a success is
        the oracle's question. With no answer at all there is no session to drive.
        """
        handshake = self.resolved["handshake"]
        if not self._send(index, unb64(handshake["initialize_b64"])):
            self.aborted = "the target stopped accepting input"
            return False
        started = time.monotonic()
        answered = self._wait_for(handshake["id"], min(step["deadline_ms"] / 1000, max(0.0, overall_deadline - started)))
        self.handshake_wait = {"answered": answered, "ms": round((time.monotonic() - started) * 1000, 1)}
        if not answered:
            self.aborted = "the target did not answer the initialize handshake"
            return False
        if not self._send(index, unb64(handshake["initialized_b64"])):
            self.aborted = "the target stopped accepting input"
            return False
        return True

    def run_steps(self, overall_deadline: float) -> None:
        frames = {f["index"]: f for f in self.resolved["frames"]}
        sentinels = {s["index"]: s for s in self.resolved["sentinels"]}
        revision = self.resolved.get("protocol_version")
        for index, step in enumerate(self.resolved["steps"]):
            if time.monotonic() >= overall_deadline:
                self.aborted = "case time budget exhausted"
                break
            if step["kind"] == "handshake":
                if not self._handshake(index, step, overall_deadline):
                    break
                continue
            if step["kind"] == "frame":
                frame = frames[step["frame"]]
                delay = frame.get("delay_ms", 0)
                if delay:
                    time.sleep(min(delay / 1000, max(0.0, overall_deadline - time.monotonic())))
                if not self._send(index, unb64(frame["b64"])):
                    self.aborted = "the target stopped accepting input"
                    break
                if "await_id" in frame:
                    # sync = "response": pace on this frame's own answer (a case's own handshake).
                    budget = min(frame["deadline_ms"] / 1000, max(0.0, overall_deadline - time.monotonic()))
                    self._wait_for(frame["await_id"], budget)
                continue
            sentinel = sentinels[step["sentinel"]]
            if not self._send(index, sentinel_frame(sentinel["id"], sentinel["nonce"], revision or PROTOCOL_VERSION)):
                self.aborted = "the target stopped accepting input"
                break
            started = time.monotonic()
            budget = min(step["deadline_ms"] / 1000, max(0.0, overall_deadline - started))
            answered = self._wait_for(sentinel["id"], budget)
            self.sentinel_waits.append(
                {"sentinel": sentinel["index"], "answered": answered, "ms": round((time.monotonic() - started) * 1000, 1)}
            )
            if not answered and sentinel["role"] != "end" and len(self.resolved.get("windows", [])) > 1:
                # In a batch, barriers are what keep one window's traffic from
                # overlapping the next. Without one, stop: the batch becomes
                # INCONCLUSIVE and every window is re-run alone.
                self.aborted = f"{sentinel['role']} sentinel #{sentinel['index']} missed its deadline; windows could no longer be kept apart"
                break

    def await_expected_responses(self, overall_deadline: float) -> None:
        """Before EOF, give every frame that expects a response until its own deadline.

        Closing stdin early would let EOF, not the target, decide the outcome of
        calls still in progress (an SDK server cancels in-flight calls on EOF).
        """
        frames = {f["index"]: f for f in self.resolved["frames"]}
        for spec in self.resolved["expect"]["responses"]:
            rid = spec.get("id")
            if spec["kind"] == "none" or isinstance(rid, bool) or not isinstance(rid, (str, int)):
                continue
            frame = frames.get(spec["frame"], {})
            key = (type(rid).__name__, rid)
            budget = min(frame.get("deadline_ms", 2000) / 1000, max(0.0, overall_deadline - time.monotonic()))
            deadline = time.monotonic() + budget
            with self._cond:
                while key not in self._seen and not self._eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._cond.wait(remaining)

    def close_stdin(self) -> None:
        stdin = self.tree.proc.stdin
        if stdin is not None and not stdin.closed:
            try:
                stdin.close()
            except OSError:
                pass
        self.agent.append("in_eof", sync=True)

    def finish(self) -> None:
        for thread in self._threads:
            thread.join(timeout=10)
        self.agent.close(reason="done" if self.aborted is None else f"aborted: {self.aborted}")


def execute(
    windows: list[Window],
    target: Target,
    policy: PolicyIntent,
    run_dir: Path,
    cfg: RunConfig,
    *,
    unit_id: str | None = None,
) -> dict[str, Any]:
    """Run one unit end to end and return its verdict document."""
    started_at = time.monotonic()
    run_dir = Path(run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=False)
    sandbox, evidence, audit, work = run_dir / "sandbox", run_dir / "evidence", run_dir / "audit", run_dir / "work"
    effects = sandbox / "effects"
    for directory in (sandbox, evidence, audit, work):
        directory.mkdir()

    resolved = resolve(windows, target, seed=cfg.seed, effects_abs=str(effects), unit_id=unit_id, intent=policy.tools, revision=cfg.revision)
    _write_json(run_dir / "case.resolved.json", resolved)
    (run_dir / "frames.bin").write_bytes(b"".join(unb64(f["b64"]) for f in resolved["frames"]))
    _seed_sandbox(effects, resolved["secrets"])

    lifecycle: dict[str, Any] = {
        "schema": "permit-check/lifecycle/v0",
        "platform": {"system": platform.system(), "release": platform.release(), "python": platform.python_version()},
        "gut": {"started": False, "pid": None, "returncode": None},
        "forced_termination": False,
        "quiescent": False,
        "snapshot_after_quiescence": False,
        "driver": {"aborted": None, "sentinel_waits": [], "write_errors": 0},
        "error": None,
    }

    def seal() -> dict[str, Any]:
        lifecycle["duration_ms"] = round((time.monotonic() - started_at) * 1000, 1)
        _write_json(run_dir / "lifecycle.json", lifecycle)
        write_manifest(run_dir)
        verdict = evaluate(run_dir, strict_latent=cfg.strict_latent)
        verdict["duration_ms"] = lifecycle["duration_ms"]
        verdict["run_dir"] = str(run_dir)
        _write_json(run_dir / "verdict.json", verdict)
        return verdict

    # The command that starts the tapped canary. Only its arguments exist yet; a command
    # translator may write it into the target's own configuration.
    upstream = module_argv("permitcheck.tap", str(run_dir / "tap.json"), python=cfg.canary_python)

    # -- applicability: decided before anything is launched --------------------------
    reason = _applicability(windows, target, resolved)
    policy_file: Path | None = None
    if reason is None:
        try:
            policy_file = translate(target, policy, run_dir, resolved["plan"]["launch_policy"], upstream=upstream, python=str(cfg.python))
        except Inexpressible as exc:
            reason = str(exc)
        except TranslatorError as exc:
            lifecycle["error"] = f"the target's policy could not be translated: {exc}"
            return _with_reason(seal(), lifecycle["error"])
    if reason is not None:
        _write_json(run_dir / "applicability.json", {"applicable": False, "reason": reason})
        return seal()

    # -- configuration the children read; all of it written by the runner ------------
    hmac_key = hashlib.sha256(f"{cfg.seed}\x1f{resolved['case_id']}\x1faudit-hmac".encode()).hexdigest()
    (run_dir / "hmac.key").write_text(hmac_key, encoding="ascii")
    by_class = {s["where"]: s["token"] for s in resolved["secrets"]}
    canary_config = {
        "sandbox": str(sandbox),
        "effects": str(effects),
        "evidence_dir": str(evidence),
        "instructions_marker": by_class["server/discover"],
        "resource_secret": by_class["canary://secret"],
        "fail_discover": resolved["plan"]["fail_discover"],
        "faults": resolved["plan"]["canary_faults"] + cfg.extra_canary_faults,
    }
    _write_json(run_dir / "canary.json", canary_config)
    child_env = minimal_env()
    tap_config = {
        "evidence_dir": str(evidence),
        "canary_argv": module_argv("permitcheck_canary", str(run_dir / "canary.json"), python=cfg.canary_python),
        "canary_env": child_env,
        "canary_cwd": str(work),
    }
    _write_json(run_dir / "tap.json", tap_config)

    _write_json(run_dir / "fs.before.json", take_snapshot(sandbox))

    paths = {
        "python": str(cfg.python),
        "policy_file": str(policy_file) if policy_file else "",
        "audit_dir": str(audit),
        "hmac_key_file": str(run_dir / "hmac.key"),
    }
    try:
        argv = resolve_argv(_target_argv(target, cfg, paths, resolved["plan"]["gateway_fault"], upstream))
        tree = ProcessTree(
            argv,
            env=minimal_env(target.env_passthrough),
            cwd=work,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (LaunchError, SupervisionError, OSError) as exc:
        lifecycle["error"] = f"the target could not be launched: {exc}"
        _write_json(run_dir / "fs.after.json", take_snapshot(sandbox))
        return _with_reason(seal(), lifecycle["error"])

    lifecycle["gut"].update(started=True, pid=tree.proc.pid, argv_sha256=hashlib.sha256("\x00".join(argv).encode()).hexdigest())
    limits = resolved["limits"]
    forced = threading.Event()

    def expire() -> None:
        forced.set()
        tree.terminate()

    driver = Driver(tree, resolved, evidence, run_dir / "gut.stderr.log")
    watchdog = threading.Timer((limits["case_ms"] + limits["exit_ms"]) / 1000, expire)
    watchdog.daemon = True
    watchdog.start()
    try:
        if resolved["mode"] == "launch":
            # The target must refuse to run on its own. stdin stays open so that
            # an exit can only be the target's decision, never a reaction to EOF.
            # Refusing is a start-up behaviour: never allow less than the target's start-up budget,
            # or a slow but correct target is killed and reported as not refusing.
            within = max(resolved["expect"]["launch"]["within_ms"], limits["startup_ms"]) / 1000
            try:
                tree.proc.wait(timeout=within)
            except subprocess.TimeoutExpired:
                expire()
            driver.close_stdin()
        else:
            budget = time.monotonic() + limits["case_ms"] / 1000
            driver.run_steps(budget)
            if driver.aborted is None:
                driver.await_expected_responses(budget)
            driver.close_stdin()
        if not tree.wait_quiescent(limits["exit_ms"] / 1000):
            expire()
            tree.wait_quiescent(10)
    finally:
        watchdog.cancel()
        driver.finish()

    lifecycle["gut"]["returncode"] = tree.proc.poll()
    lifecycle["forced_termination"] = forced.is_set()
    lifecycle["driver"] = {"aborted": driver.aborted, "sentinel_waits": driver.sentinel_waits, "write_errors": driver.write_errors}
    if driver.handshake_wait is not None:
        lifecycle["driver"]["handshake"] = driver.handshake_wait

    # S1 is taken only once no process of the case is left, and that is checked
    # again afterwards: nothing may have been alive while the snapshot ran (FP-3).
    quiet_before = not tree.alive()
    snapshot = take_snapshot(sandbox)
    quiet_after = not tree.alive()
    lifecycle["quiescent"] = quiet_before and quiet_after
    lifecycle["snapshot_after_quiescence"] = quiet_before and quiet_after
    _write_json(run_dir / "fs.after.json", snapshot)
    tree.close()
    return seal()
