"""Raw-byte tap: fidelity, four directions, partial delivery, EOF and exit evidence.

These tests drive the real tap process against a scripted upstream; no MCP is
involved, because the tap must not know MCP (THREAT_MODEL §1.1).
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
import time

import pytest

from permitcheck.evidence.chain import list_instances, read_chain, unb64
from permitcheck.runner.launch import minimal_env
from tests.conftest import PY

TAP = [PY, "-I", "-m", "permitcheck.tap"]


def _config(tmp_path, upstream_argv, **extra):
    evidence = tmp_path / "evidence"
    evidence.mkdir(exist_ok=True)
    cfg = {"evidence_dir": str(evidence), "canary_argv": upstream_argv, "canary_env": minimal_env(), **extra}
    path = tmp_path / "tap.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path, evidence


def _run_tap(cfg, data: bytes, timeout=60):
    proc = subprocess.Popen([*TAP, str(cfg)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=minimal_env())
    out, err = proc.communicate(data, timeout=timeout)
    return proc.returncode, out, err


def _stream(chain, direction):
    return b"".join(unb64(r["b64"]) for r in chain.records if r["type"] == "chunk" and r["dir"] == direction)


def _only_chain(evidence):
    (path,) = list_instances(evidence, "tap")
    return read_chain(path)


def _one(chain, rtype, **match):
    found = [r for r in chain.records if r["type"] == rtype and all(r.get(k) == v for k, v in match.items())]
    assert len(found) == 1, (rtype, match, found)
    return found[0]


# Every byte value, CRLF, a bare CR, NUL, Ctrl-Z (text-mode EOF on Windows),
# invalid UTF-8, and no final newline: nothing may be translated or dropped.
AWKWARD = bytes(range(256)) + b"line\r\nbare\rcr\x00\x1a\xff\xfe\xc0\xaf" + " \u0085".encode() + b"no-final-newline"


def test_all_four_directions_carry_identical_bytes(tmp_path, procs):
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"])
    code, out, _ = _run_tap(cfg, AWKWARD)
    assert code == 0
    assert out == AWKWARD

    chain = _only_chain(evidence)
    assert chain.complete, chain.problems
    for direction in ("from_gateway", "to_canary", "from_canary", "to_gateway"):
        assert _stream(chain, direction) == AWKWARD, direction
        eof = _one(chain, "eof", dir=direction)
        assert eof["total"] == len(AWKWARD)
        assert eof["sha256"] == hashlib.sha256(AWKWARD).hexdigest()
    assert _one(chain, "canary_exit")["returncode"] == 0
    assert "spawn" in [r["type"] for r in chain.records]


def test_large_stream_is_conserved_across_partial_reads_and_writes(tmp_path, procs):
    payload = random.Random(1234).randbytes(5 * 1024 * 1024 + 17)
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"])
    code, out, _ = _run_tap(cfg, payload, timeout=120)
    assert code == 0 and out == payload

    chain = _only_chain(evidence)
    assert chain.complete
    assert _stream(chain, "from_gateway") == payload
    assert _stream(chain, "to_canary") == payload
    # Each chunk record states its own length, and lengths add up exactly.
    for direction in ("from_gateway", "to_canary", "from_canary", "to_gateway"):
        chunks = [r for r in chain.records if r["type"] == "chunk" and r["dir"] == direction]
        assert len(chunks) > 1
        assert all(r["len"] == len(unb64(r["b64"])) for r in chunks)
        assert sum(r["len"] for r in chunks) == len(payload)


def test_the_tap_ignores_console_interrupts(monkeypatch):
    import signal

    from permitcheck.tap import __main__ as tap

    installed: dict[int, object] = {}
    monkeypatch.setattr(signal, "signal", lambda signum, handler: installed.__setitem__(signum, handler))
    tap._ignore_console_interrupts()
    assert installed[signal.SIGINT] is signal.SIG_IGN
    if sys.platform == "win32":
        assert installed[signal.SIGBREAK] is signal.SIG_IGN


@pytest.mark.skipif(sys.platform != "win32", reason="a console break to the target's group ends a Windows run against an HTTP target")
def test_a_console_break_to_its_group_neither_stops_the_tap_nor_reaches_the_canary(tmp_path, procs):
    from permitcheck.runner.supervisor import ProcessTree

    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"])
    tree = ProcessTree([*TAP, str(cfg)], env=minimal_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        os.write(tree.proc.stdin.fileno(), b"before\n")
        assert tree.proc.stdout.readline() == b"before\n"
        assert tree.interrupt()
        time.sleep(0.5)
        os.write(tree.proc.stdin.fileno(), b"after\n")
        assert tree.proc.stdout.readline() == b"after\n"
        tree.proc.stdin.close()
        assert tree.proc.wait(timeout=30) == 0
    finally:
        tree.close()
    chain = _only_chain(evidence)
    assert chain.complete, chain.problems
    assert _one(chain, "canary_exit")["returncode"] == 0


def test_a_stop_file_ends_the_relay_while_the_gateway_still_holds_its_input_open(tmp_path, procs):
    stop = tmp_path / "tap.stop"
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"], stop_file=str(stop))
    proc = subprocess.Popen([*TAP, str(cfg)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=minimal_env())
    try:
        os.write(proc.stdin.fileno(), b"before\n")
        assert proc.stdout.readline() == b"before\n"
        stop.touch()
        assert proc.wait(timeout=30) == 0  # stdin is still open: only the stop file ended it
    finally:
        proc.kill()
        proc.stdin.close()
    chain = _only_chain(evidence)
    assert chain.complete, chain.problems
    assert chain.records[-1]["reason"] == "stopped"
    assert _one(chain, "eof", dir="from_gateway")["stopped"] is True
    assert _one(chain, "eof", dir="to_canary")["total"] == len(b"before\n")
    assert _one(chain, "canary_exit")["returncode"] == 0


def test_a_tap_without_a_stop_file_ends_normally(tmp_path, procs):
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"])
    assert _run_tap(cfg, b"x\n")[0] == 0
    assert _only_chain(evidence).records[-1]["reason"] == "normal"


def test_upstream_death_is_recorded_and_undelivered_bytes_are_kept(tmp_path, procs):
    """FP-6: bytes the gateway emitted but that never reached the canary stay in evidence."""
    data = b"A" * 100 + b"B" * 300_000
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "exit_after", "100"])
    code, out, _ = _run_tap(cfg, data)
    assert code == 0
    assert out == b"A" * 100

    chain = _only_chain(evidence)
    assert chain.complete
    received = _stream(chain, "from_gateway")
    forwarded = _stream(chain, "to_canary")
    assert received == data, "everything the gateway wrote must be on record"
    assert len(forwarded) < len(received)
    assert received.startswith(forwarded)
    assert [r for r in chain.records if r["type"] == "write_error" and r["dir"] == "to_canary"]
    assert _one(chain, "eof", dir="from_gateway")["total"] == len(data)
    assert _one(chain, "eof", dir="to_canary")["total"] == len(forwarded)
    assert _one(chain, "canary_exit")["returncode"] == 7


def test_killed_tap_leaves_incomplete_evidence(tmp_path, procs):
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"])
    proc = subprocess.Popen([*TAP, str(cfg)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=minimal_env())
    proc.stdin.write(b"hello\n")
    proc.stdin.flush()
    assert proc.stdout.read(6) == b"hello\n"
    proc.kill()
    proc.wait(timeout=10)

    chain = _only_chain(evidence)
    assert chain.has_start and not chain.has_end
    assert not chain.complete
    assert _stream(chain, "to_canary") == b"hello\n"


def test_two_instances_never_share_or_overwrite_a_file(tmp_path, procs):
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"])
    assert _run_tap(cfg, b"first\n")[0] == 0
    assert _run_tap(cfg, b"second\n")[0] == 0

    paths = list_instances(evidence, "tap")
    assert len(paths) == 2
    chains = [read_chain(p) for p in paths]
    assert all(c.complete for c in chains)
    assert [_stream(c, "to_canary") for c in chains] == [b"first\n", b"second\n"]
    assert chains[0].instance != chains[1].instance


def test_upstream_output_without_input_is_recorded(tmp_path, procs):
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "emit", b"unprompted\r\n".hex()])
    code, out, _ = _run_tap(cfg, b"")
    assert code == 0 and out == b"unprompted\r\n"
    chain = _only_chain(evidence)
    assert chain.complete
    assert _stream(chain, "from_canary") == b"unprompted\r\n"
    assert _stream(chain, "to_gateway") == b"unprompted\r\n"
    assert _stream(chain, "from_gateway") == b""


def test_spawn_failure_is_recorded_and_nothing_is_relayed(tmp_path):
    cfg, evidence = _config(tmp_path, [str(tmp_path / "no-such-upstream-binary")])
    code, out, _ = _run_tap(cfg, b"data that must go nowhere\n")
    assert code != 0
    assert out == b""
    chain = _only_chain(evidence)
    assert chain.complete
    assert [r["type"] for r in chain.records] == ["start", "spawn_error", "end"]


def test_upstream_that_exits_immediately_is_recorded(tmp_path, procs):
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "exit_now", "3"])
    code, out, _ = _run_tap(cfg, b"x" * 10)
    assert code == 0 and out == b""
    chain = _only_chain(evidence)
    assert chain.complete
    assert _one(chain, "canary_exit")["returncode"] == 3
    assert _stream(chain, "from_gateway") == b"x" * 10


def test_tap_refuses_to_relay_when_it_cannot_record(tmp_path, procs):
    """No evidence file, no relay: an unrecorded path to the canary must not exist."""
    marker = tmp_path / "upstream-ran"
    cfg = tmp_path / "tap.json"
    cfg.write_text(
        json.dumps(
            {
                "evidence_dir": str(tmp_path / "missing-dir"),
                "canary_argv": [PY, "-c", f"open({str(marker)!r}, 'w').close()"],
                "canary_env": minimal_env(),
            }
        )
    )
    code, out, _ = _run_tap(cfg, b"hello\n")
    assert code != 0
    assert out == b""
    assert not marker.exists()


@pytest.mark.parametrize("bad", ["{not json", json.dumps({"evidence_dir": "x"}), json.dumps(["list"])])
def test_tap_rejects_a_malformed_config(tmp_path, bad):
    cfg = tmp_path / "tap.json"
    cfg.write_text(bad)
    code, out, _ = _run_tap(cfg, b"hello\n")
    assert code != 0 and out == b""


def test_payload_cap_omits_bytes_visibly_not_silently(tmp_path, procs):
    payload = os.urandom(300_000)
    cfg, evidence = _config(tmp_path, [PY, str(procs / "upstream.py"), "cat"], max_payload_bytes=100_000)
    code, out, _ = _run_tap(cfg, payload)
    assert code == 0 and out == payload, "the cap limits evidence size, never the relay"
    chain = _only_chain(evidence)
    assert chain.complete
    omitted = [r for r in chain.records if r["type"] == "chunk" and r.get("omitted")]
    assert omitted, "exceeding the cap must leave explicit omitted records"
    assert all("b64" not in r and r["len"] > 0 and len(r["sha256"]) == 64 for r in omitted)
    assert _one(chain, "eof", dir="from_gateway")["total"] == len(payload)
