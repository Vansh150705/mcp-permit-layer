"""Process-tree supervision and launch hardening (FP-3; SDK_COMPATIBILITY §3.5–3.6)."""

from __future__ import annotations

import subprocess
import sys

import pytest

from permitcheck.runner.launch import LaunchError, minimal_env, resolve_argv
from permitcheck.runner.supervisor import ProcessTree
from tests.conftest import PY, pid_alive, wait_until


def _tree(argv, **kw):
    return ProcessTree(argv, env=minimal_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **kw)


def test_terminate_kills_the_child_and_its_descendants(procs):
    tree = _tree([PY, str(procs / "spawn_grandchild.py"), "stay"])
    try:
        grandchild = int(tree.proc.stdout.readline())
        assert pid_alive(grandchild)
        assert tree.alive()
        tree.terminate()
        assert wait_until(lambda: not tree.alive())
        assert wait_until(lambda: not pid_alive(grandchild))
        assert tree.proc.wait(timeout=10) is not None
    finally:
        tree.close()


def test_interrupt_stops_a_target_the_way_a_server_is_stopped(procs):
    tree = _tree([PY, str(procs / "stop_on_interrupt.py")])
    try:
        assert tree.proc.stdout.readline().strip() == b"ready"
        assert tree.interrupt()
        assert tree.wait_quiescent(10)
        assert tree.proc.stdout.read().strip() == b"stopped"
        assert tree.proc.wait(timeout=10) == 0
    finally:
        tree.close()


def test_interrupt_does_not_stop_a_descendant_that_ignores_console_interrupts(procs):
    """The tap ignores them, so it outlives the target and still sees its input end (D-32)."""
    tree = _tree([PY, str(procs / "stop_on_interrupt.py"), "child"])
    try:
        grandchild = int(tree.proc.stdout.readline())
        assert tree.proc.stdout.readline().strip() == b"ready"
        assert tree.interrupt()
        assert tree.proc.wait(timeout=10) == 0
        assert pid_alive(grandchild)
        assert tree.alive()
    finally:
        tree.terminate()
        tree.close()


def test_interrupt_after_the_target_exited_sends_nothing():
    tree = _tree([PY, "-c", "pass"])
    try:
        tree.proc.wait(timeout=10)
        assert tree.interrupt() is False
    finally:
        tree.close()


def test_orphaned_grandchild_keeps_the_tree_non_quiescent(procs):
    """The direct child exiting is not quiescence (FP-3): a descendant may still act."""
    tree = _tree([PY, str(procs / "spawn_grandchild.py"), "leave"])
    try:
        grandchild = int(tree.proc.stdout.readline())
        assert tree.proc.wait(timeout=10) == 0
        assert pid_alive(grandchild)
        assert tree.alive(), "tree must not report quiescent while a descendant runs"
        assert not tree.wait_quiescent(0.3)
        tree.terminate()
        assert tree.wait_quiescent(10)
        assert wait_until(lambda: not pid_alive(grandchild))
    finally:
        tree.close()


def test_clean_exit_is_quiescent_and_reports_the_exit_code():
    tree = _tree([PY, "-c", "import sys; sys.exit(5)"])
    try:
        assert tree.proc.wait(timeout=10) == 5
        assert tree.wait_quiescent(10)
        assert not tree.alive()
    finally:
        tree.close()


def test_close_leaves_no_process_behind(procs):
    tree = _tree([PY, str(procs / "spawn_grandchild.py"), "stay"])
    grandchild = int(tree.proc.stdout.readline())
    child = tree.proc.pid
    tree.close()
    assert wait_until(lambda: not pid_alive(child))
    assert wait_until(lambda: not pid_alive(grandchild))


def test_child_environment_is_minimal(monkeypatch):
    monkeypatch.setenv("PERMITCHECK_TEST_SECRET", "must-not-leak")
    tree = _tree([PY, "-c", "import os; print(sorted(os.environ))"])
    try:
        out = tree.proc.stdout.read().decode()
        tree.proc.wait(timeout=10)
    finally:
        tree.close()
    assert "PERMITCHECK_TEST_SECRET" not in out
    assert "PATH" in out


def test_minimal_env_passes_only_named_variables(monkeypatch):
    monkeypatch.setenv("KEEP_ME", "1")
    monkeypatch.setenv("DROP_ME", "1")
    env = minimal_env(passthrough=["KEEP_ME"], extra={"ADDED": "x"})
    assert env["KEEP_ME"] == "1" and env["ADDED"] == "x"
    assert "DROP_ME" not in env


def test_unknown_executable_is_a_launch_error():
    with pytest.raises(LaunchError):
        resolve_argv(["permitcheck-no-such-program-xyz", "--version"])
    with pytest.raises(LaunchError):
        resolve_argv([])


def test_python_executable_resolves_to_itself():
    assert resolve_argv([PY, "-c", "pass"])[1:] == ["-c", "pass"]


@pytest.mark.skipif(sys.platform != "win32", reason=".cmd shims exist only on Windows")
class TestWindowsCmdShim:
    def _shim(self, tmp_path):
        shim = tmp_path / "tool shim.cmd"
        shim.write_text("@echo off\r\necho ARGS:%*\r\n", encoding="ascii")
        return shim

    def test_cmd_shim_is_resolved_by_bare_name_and_runs(self, tmp_path, monkeypatch):
        self._shim(tmp_path)
        monkeypatch.setenv("PATH", str(tmp_path), prepend=";")
        argv = resolve_argv(["tool shim", "--flag", "value-1"])
        assert argv[0].lower().endswith("tool shim.cmd")
        tree = ProcessTree(argv, env=minimal_env(passthrough=["PATH"]), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            out = tree.proc.stdout.read().decode()
            assert tree.proc.wait(timeout=20) == 0
        finally:
            tree.close()
        assert "ARGS:--flag value-1" in out

    @pytest.mark.parametrize("hostile", ["a&calc", "a|b", "%PATH%", 'a"b', "a^b", "a b", "a>b", "(x)", "a\nb", "!x!"])
    def test_cmd_shim_refuses_arguments_that_cmd_would_interpret(self, tmp_path, hostile):
        shim = self._shim(tmp_path)
        with pytest.raises(LaunchError):
            resolve_argv([str(shim), hostile])

    def test_exe_targets_accept_arbitrary_arguments(self):
        assert resolve_argv([PY, "-c", "print('a&b|c')"])[2] == "print('a&b|c')"
