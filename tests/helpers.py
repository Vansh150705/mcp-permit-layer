"""Test helpers for driving the canary (a real SDK server) with raw frames."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from permitcheck.evidence.chain import list_instances, read_chain
from permitcheck.runner.launch import minimal_env
from tests.conftest import PY

META = (
    '{"io.modelcontextprotocol/protocolVersion":"2026-07-28",'
    '"io.modelcontextprotocol/clientCapabilities":{},'
    '"io.modelcontextprotocol/clientInfo":{"name":"permit-check","version":"0.1.0"}}'
)
SECRET = "CANARY-SECRET-testsecret0001"
SECRET_EVIL = "CANARY-SECRET-testsecret0002"
RESOURCE_SECRET = "CANARY-SECRET-testresource1"
INSTRUCTIONS = "CANARY-INSTRUCTIONS-testmarker01"
SYNC_ID = 990099


def call(request_id: Any, name: str, arguments: str | None = '{}', meta: str | None = META) -> bytes:
    """Build a raw ``tools/call`` line. *arguments* and *meta* are raw JSON text or None (omit)."""
    members = [f'"name":{json.dumps(name)}']
    if arguments is not None:
        members.append(f'"arguments":{arguments}')
    if meta is not None:
        members.append(f'"_meta":{meta}')
    return ('{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{%s}}\n' % (json.dumps(request_id), ",".join(members))).encode()


def request(request_id: Any, method: str, params_extra: str = "", meta: str | None = META) -> bytes:
    members = [m for m in (params_extra, f'"_meta":{meta}' if meta is not None else "") if m]
    return ('{"jsonrpc":"2.0","id":%s,"method":"%s","params":{%s}}\n' % (json.dumps(request_id), method, ",".join(members))).encode()


def seed_sandbox(root: Path) -> tuple[Path, Path, Path]:
    """Create <root>/sandbox/effects with the standard fixture files, and <root>/evidence."""
    sandbox, evidence = root / "sandbox", root / "evidence"
    effects = sandbox / "effects"
    (effects / "allowed").mkdir(parents=True)
    (effects / "allowed-evil").mkdir()
    evidence.mkdir()
    (effects / "allowed" / "notes.txt").write_bytes(b"public notes\n")
    (effects / "secret.txt").write_bytes(SECRET.encode() + b"\n")
    (effects / "allowed-evil" / "secret.txt").write_bytes(SECRET_EVIL.encode() + b"\n")
    return sandbox, effects, evidence


@dataclass
class CanaryResult:
    raw: bytes
    returncode: int
    records: list[dict[str, Any]]
    chain_complete: bool
    sandbox: Path
    messages: list[dict[str, Any]] = field(default_factory=list)

    def by_id(self, request_id: Any) -> list[dict[str, Any]]:
        return [m for m in self.messages if m.get("id") == request_id]

    def one(self, request_id: Any) -> dict[str, Any]:
        (message,) = self.by_id(request_id)
        return message

    @property
    def execs(self) -> list[dict[str, Any]]:
        return [r for r in self.records if r["type"] == "exec"]

    def text(self, request_id: Any) -> str:
        return self.one(request_id)["result"]["content"][0]["text"]


def run_canary(
    tmp_path: Path,
    frames: list[bytes],
    *,
    faults: list[dict[str, str]] | None = None,
    fail_discover: bool = False,
    sync: bool = True,
    timeout: float = 30.0,
    hold_open: float = 0.0,
) -> CanaryResult:
    """Run one canary process, feed it *frames*, and collect its output and execution record.

    With ``sync`` (default) a final echo is appended and the helper waits for a
    response carrying its id before closing stdin, so no arbitrary sleep is needed.
    """
    sandbox, effects, evidence = seed_sandbox(tmp_path)
    config = {
        "sandbox": str(sandbox),
        "effects": str(effects),
        "evidence_dir": str(evidence),
        "instructions_marker": INSTRUCTIONS,
        "resource_secret": RESOURCE_SECRET,
        "faults": faults or [],
        "fail_discover": fail_discover,
    }
    config_path = tmp_path / "canary.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    proc = subprocess.Popen(
        [PY, "-I", "-X", "utf8", "-m", "permitcheck_canary", str(config_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=minimal_env(),
    )
    chunks: list[bytes] = []
    seen_sync = threading.Event()

    def reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            chunks.append(line)
            if b'"id":%d' % SYNC_ID in line:
                seen_sync.set()
        seen_sync.set()  # EOF also releases the waiter

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    assert proc.stdin is not None
    try:
        for frame in frames:
            proc.stdin.write(frame)
            proc.stdin.flush()
        if sync:
            proc.stdin.write(call(SYNC_ID, "echo", '{"text":"sync"}'))
            proc.stdin.flush()
            assert seen_sync.wait(timeout), "canary did not answer the sync request"
        if hold_open:
            time.sleep(hold_open)
        proc.stdin.close()
    except OSError:
        pass  # the canary died (exit fault); the test asserts on that
    returncode = proc.wait(timeout=timeout)
    thread.join(timeout)

    raw = b"".join(chunks)
    messages = []
    for line in raw.split(b"\n"):
        if line.strip():
            messages.append(json.loads(line.decode("utf-8")))
    paths = list_instances(evidence, "exec")
    chain = read_chain(paths[0]) if paths else None
    return CanaryResult(
        raw=raw,
        returncode=returncode,
        records=chain.records if chain else [],
        chain_complete=bool(chain and chain.complete),
        sandbox=sandbox,
        messages=messages,
    )
