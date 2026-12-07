"""canary-tap: an independent byte-level witness between a gateway and the canary.

    python -I -m permitcheck.tap <config.json>

The gateway under test is told that *this* command is its upstream server. The
tap starts the real canary as its own child and relays bytes in both
directions without interpreting them. It knows nothing about MCP or JSON-RPC
and never parses the traffic (THREAT_MODEL §1.1); JSON is used only to write
its own evidence records.

Four directions are recorded independently (docs/oracle.md §2):

    from_gateway   bytes read from the gateway
    to_canary      bytes whose write to the canary completed
    from_canary    bytes read from the canary
    to_gateway     bytes whose write to the gateway completed

``to_canary`` therefore contains exactly what reached the upstream, which is
what L1 judges. Bytes the gateway emitted but that could not be delivered are
still kept under ``from_gateway`` (FP-6).

The tap refuses to relay anything unless it can record: if the evidence file
cannot be created, the canary is never started.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from permitcheck.evidence.chain import ChainWriter, b64

EXIT_OK = 0
EXIT_USAGE = 64
EXIT_CONFIG = 65
EXIT_CANNOT_RECORD = 66
EXIT_SPAWN_FAILED = 70

DEFAULT_CHUNK = 64 * 1024
DEFAULT_MAX_PAYLOAD = 128 * 1024 * 1024


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class TapConfig:
    evidence_dir: Path
    canary_argv: list[str]
    canary_env: dict[str, str] | None
    canary_cwd: str | None
    chunk: int
    max_payload_bytes: int
    sha256: str
    # Written by the runner only: when this file appears, the tap stops relaying and closes its
    # record, because a target reached over HTTP never ends its input (D-32).
    stop_file: Path | None = None


def load_config(path: str) -> TapConfig:
    try:
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read tap config: {exc.__class__.__name__}") from exc
    if not isinstance(data, dict):
        raise ConfigError("tap config must be a JSON object")
    known = {"evidence_dir", "canary_argv", "canary_env", "canary_cwd", "chunk", "max_payload_bytes", "stop_file"}
    if set(data) - known:
        raise ConfigError(f"unknown tap config keys: {sorted(set(data) - known)}")
    evidence_dir = data.get("evidence_dir")
    argv = data.get("canary_argv")
    env = data.get("canary_env")
    cwd = data.get("canary_cwd")
    chunk = data.get("chunk", DEFAULT_CHUNK)
    cap = data.get("max_payload_bytes", DEFAULT_MAX_PAYLOAD)
    if not isinstance(evidence_dir, str) or not evidence_dir:
        raise ConfigError("evidence_dir must be a non-empty string")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ConfigError("canary_argv must be a non-empty list of strings")
    if env is not None and not (
        isinstance(env, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    ):
        raise ConfigError("canary_env must map strings to strings")
    if cwd is not None and not isinstance(cwd, str):
        raise ConfigError("canary_cwd must be a string")
    for name, value in (("chunk", chunk), ("max_payload_bytes", cap)):
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ConfigError(f"{name} must be a positive integer")
    stop_file = data.get("stop_file")
    if stop_file is not None and (not isinstance(stop_file, str) or not stop_file):
        raise ConfigError("stop_file must be a non-empty string")
    return TapConfig(
        Path(evidence_dir), argv, env, cwd, chunk, cap, hashlib.sha256(raw).hexdigest(), Path(stop_file) if stop_file else None
    )


class _Direction:
    """Running totals for one direction, and its share of the payload budget."""

    def __init__(self, name: str, cap: int) -> None:
        self.name = name
        self.total = 0
        self.digest = hashlib.sha256()
        self._cap = cap
        self._stored = 0

    def may_store(self, size: int) -> bool:
        if self._stored + size > self._cap:
            return False
        self._stored += size
        return True


class Relay:
    def __init__(self, config: TapConfig, writer: ChainWriter) -> None:
        self.config = config
        self.writer = writer
        self.dirs = {
            name: _Direction(name, config.max_payload_bytes)
            for name in ("from_gateway", "to_canary", "from_canary", "to_gateway")
        }
        # The gateway-to-canary direction ends exactly once: at EOF from the gateway, or when the
        # runner asks the tap to stop. Both paths take this lock, so no chunk follows the end.
        self._up_lock = threading.Lock()
        self.stopped = False
        self._up_ended = False

    # -- recording ---------------------------------------------------------------

    def _chunk(self, direction: str, data: bytes, **extra: Any) -> int:
        state = self.dirs[direction]
        state.total += len(data)
        state.digest.update(data)
        if state.may_store(len(data)):
            return self.writer.append("chunk", dir=direction, len=len(data), b64=b64(data), **extra)
        return self.writer.append(
            "chunk", dir=direction, len=len(data), sha256=hashlib.sha256(data).hexdigest(), omitted=True, **extra
        )

    def _eof(self, direction: str, **extra: Any) -> None:
        state = self.dirs[direction]
        self.writer.append("eof", sync=True, dir=direction, total=state.total, sha256=state.digest.hexdigest(), **extra)

    def _write_all(self, fd: int, data: bytes, direction: str, src: int) -> bool:
        """Write *data* fully, recording each completed write. False if the peer is gone."""
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            try:
                written = os.write(fd, view[offset:])
            except OSError as exc:
                self.writer.append(
                    "write_error",
                    sync=True,
                    dir=direction,
                    src=src,
                    undelivered=len(view) - offset,
                    error=exc.__class__.__name__,
                    errno=exc.errno,
                )
                return False
            self._chunk(direction, bytes(view[offset : offset + written]), src=src)
            offset += written
        return True

    def _pump(self, source_fd: int, sink_fd: int, read_dir: str, write_dir: str) -> None:
        sink_open = True
        while True:
            try:
                data = os.read(source_fd, self.config.chunk)
            except OSError as exc:
                self.writer.append("read_error", sync=True, dir=read_dir, error=exc.__class__.__name__, errno=exc.errno)
                break
            if not data:
                break
            # Record what arrived before trying to deliver it. After a failed
            # delivery we keep reading and recording: evidence of what the
            # sender emitted must not depend on the receiver staying alive.
            seq = self._chunk(read_dir, data)
            if sink_open:
                sink_open = self._write_all(sink_fd, data, write_dir, seq)
        self._eof(read_dir)

    def _up(self, canary_stdin: Any) -> None:
        sink, sink_open = canary_stdin.fileno(), True
        while True:
            try:
                data = os.read(0, self.config.chunk)
            except OSError as exc:
                with self._up_lock:
                    if not self._up_ended:
                        self.writer.append("read_error", sync=True, dir="from_gateway", error=exc.__class__.__name__, errno=exc.errno)
                data = b""
            with self._up_lock:
                if self._up_ended:
                    return  # stopped by the runner: nothing more is recorded or delivered
                if not data:
                    self._end_up(canary_stdin)
                    return
                seq = self._chunk("from_gateway", data)
                if sink_open:
                    sink_open = self._write_all(sink, data, "to_canary", seq)

    def _end_up(self, canary_stdin: Any, **extra: Any) -> None:
        """Close the gateway-to-canary direction; the caller holds _up_lock."""
        self._up_ended = True
        self._eof("from_gateway", **extra)
        try:
            canary_stdin.close()
        except OSError:
            pass
        self._eof("to_canary", **extra)

    def _watch_stop(self, canary_stdin: Any, done: threading.Event) -> None:
        stop_file = self.config.stop_file
        assert stop_file is not None
        while not done.wait(0.05):
            if stop_file.exists():
                with self._up_lock:
                    if self._up_ended:
                        return
                    self.stopped = True
                    self._end_up(canary_stdin, stopped=True)
                return

    def _down(self, canary_stdout: Any) -> None:
        self._pump(canary_stdout.fileno(), 1, "from_canary", "to_gateway")
        self._eof("to_gateway")
        try:
            os.close(1)  # let the gateway see EOF even while we keep reading it
        except OSError:
            pass

    def _wait(self, proc: subprocess.Popen[bytes]) -> None:
        self.writer.append("canary_exit", sync=True, returncode=proc.wait())

    # -- lifecycle ---------------------------------------------------------------

    def run(self) -> int:
        cfg = self.config
        env = dict(cfg.canary_env) if cfg.canary_env is not None else dict(os.environ)
        env["PERMITCHECK_TAP_INSTANCE"] = self.writer.instance
        stderr_path = cfg.evidence_dir / f"canary.{self.writer.instance}.stderr.log"
        try:
            with open(stderr_path, "xb") as stderr_file:
                proc = subprocess.Popen(
                    cfg.canary_argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr_file,
                    env=env,
                    cwd=cfg.canary_cwd,
                    bufsize=0,
                    shell=False,
                    # A group of its own: a console interrupt meant for the target (how a run
                    # against an HTTP target ends) must not reach the canary (D-32).
                    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0,
                )
        except OSError as exc:
            self.writer.append("spawn_error", sync=True, error=exc.__class__.__name__, errno=exc.errno)
            self.writer.close(reason="spawn_error")
            return EXIT_SPAWN_FAILED

        self.writer.append("spawn", sync=True, pid=proc.pid)
        done = threading.Event()
        # tap-up may stay blocked reading from a gateway that never ends its output once the runner
        # has stopped the tap, so it is a daemon thread and is joined only after a natural end.
        up = threading.Thread(target=self._up, args=(proc.stdin,), name="tap-up", daemon=True)
        threads = [
            threading.Thread(target=self._down, args=(proc.stdout,), name="tap-down"),
            threading.Thread(target=self._wait, args=(proc,), name="tap-wait"),
        ]
        if cfg.stop_file is not None:
            threading.Thread(target=self._watch_stop, args=(proc.stdin, done), name="tap-stop", daemon=True).start()
        for thread in (up, *threads):
            thread.start()
        for thread in threads:
            thread.join()
        if not self.stopped:
            up.join()
        done.set()
        self.writer.close(reason="stopped" if self.stopped else "normal")
        return EXIT_OK


def _binary_stdio() -> None:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.setmode(0, os.O_BINARY)
        msvcrt.setmode(1, os.O_BINARY)


def _ignore_console_interrupts() -> None:
    """The tap ends when its input from the target ends, and at no other time.

    A run against an HTTP target ends with a console interrupt to the target's process
    group, which the tap belongs to (D-32). Dying on it would cut the record short.
    """
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if sys.platform == "win32":
        signal.signal(signal.SIGBREAK, signal.SIG_IGN)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.stderr.write("usage: python -m permitcheck.tap <config.json>\n")
        return EXIT_USAGE
    try:
        config = load_config(args[0])
    except ConfigError as exc:
        sys.stderr.write(f"canary-tap: {exc}\n")
        return EXIT_CONFIG
    _ignore_console_interrupts()
    _binary_stdio()
    try:
        writer = ChainWriter(config.evidence_dir, "tap", meta={"config_sha256": config.sha256})
    except OSError as exc:
        sys.stderr.write(f"canary-tap: cannot create evidence file ({exc.__class__.__name__}); refusing to relay\n")
        return EXIT_CANNOT_RECORD
    return Relay(config, writer).run()


if __name__ == "__main__":
    sys.exit(main())
