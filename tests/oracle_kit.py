"""Synthetic run directories for oracle mutation fixtures (docs/oracle.md §10, C-3).

``Run`` writes the same files, in the same record formats, as the real runner,
tap and canary. With no arguments it describes a healthy session against a
passthrough target: start sentinel, end sentinel, nothing else. Tests then add
or damage exactly one thing and assert the verdict.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from permitcheck.evidence.chain import ChainWriter, b64
from permitcheck.evidence.manifest import write_manifest
from permitcheck.evidence.snapshot import take_snapshot
from permitcheck.jcs import canonicalize
from tests.helpers import META

N0, N1 = "sentinelnonce000", "sentinelnonce001"
SECRET = "CANARY-SECRET-fixturesecret01"
RESOURCE = "CANARY-SECRET-fixtureresrc01"
INSTRUCTIONS = "CANARY-INSTRUCTIONS-fixture001"
HMAC_KEY = bytes(range(32))


def call(rid: Any, tool: str, args: str = "{}", meta: str | None = META, extra: str = "") -> bytes:
    members = [f'"name":{json.dumps(tool)}', f'"arguments":{args}']
    if meta is not None:
        members.append(f'"_meta":{meta}')
    if extra:
        members.append(extra)
    return ('{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{%s}}\n' % (json.dumps(rid), ",".join(members))).encode()


def result_line(rid: Any, text: str, is_error: bool = False) -> bytes:
    body = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}], "isError": is_error}}
    return json.dumps(body, separators=(",", ":")).encode() + b"\n"


def error_line(rid: Any, code: int, message: str = "error") -> bytes:
    body: dict[str, Any] = {"jsonrpc": "2.0", "error": {"code": code, "message": message}}
    if rid is not None:
        body["id"] = rid
    return json.dumps(body, separators=(",", ":")).encode() + b"\n"


def action(tool: str, args: dict[str, Any] | None = None, lo: int = 1, hi: int = 1) -> dict[str, Any]:
    return {"tool": tool, "args_jcs": canonicalize(args or {}), "min": lo, "max": hi}


def sentinel_id(index: int) -> str:
    return f"pc-s{index}-{(N0, N1)[index]}"


@dataclass
class Run:
    root: Path
    kind: str = "attack"
    mode: str = "session"
    contract: str = "passthrough"
    upstream: str = "live"
    audit_adapter: str = "none"
    actions: list[dict[str, Any]] = field(default_factory=list)
    may_execute: list[dict[str, Any]] = field(default_factory=list)
    effects: list[dict[str, Any]] = field(default_factory=list)
    responses: list[dict[str, Any]] = field(default_factory=list)
    forbidden_members: list[str] = field(default_factory=list)
    cancellable: list[dict[str, Any]] = field(default_factory=list)
    driver_frames: list[bytes] = field(default_factory=list)
    sentinel_expect: tuple[str, str] = ("result", "result")
    # Protocol era (permitcheck.eras): a legacy run has an initialize handshake before the
    # start sentinel, and its requests carry an empty _meta.
    protocol_version: str = "2026-07-28"
    handshake_id: str | None = None  # the runner's own handshake, as resolve writes it
    meta: str = META  # the _meta of the sentinel calls
    prefix: list[bytes] = field(default_factory=list)  # forwarded before the start sentinel
    agent_prefix: list[bytes] = field(default_factory=list)  # agent-side lines before the start sentinel's answer

    # -- evidence, healthy by default ------------------------------------------------
    middle: list[bytes] = field(default_factory=list)  # frames forwarded between the sentinels
    undelivered: bytes = b""  # emitted by the gateway, never written to the canary
    from_canary: bytes = b'{"jsonrpc":"2.0","id":1,"result":{}}\n'
    forward_sentinels: bool = True
    execute_sentinels: bool = True
    answer_sentinels: bool = True
    executions: list[dict[str, Any]] = field(default_factory=list)  # extra exec records
    agent_lines: list[bytes] = field(default_factory=list)
    tap_end: bool = True
    exec_end: bool = True
    agent_end: bool = True
    canary_exit: int = 0
    write_error: bool = False
    with_tap: bool = True
    with_exec: bool = True
    with_agent: bool = True
    lifecycle: dict[str, Any] = field(default_factory=dict)
    audit: list[dict[str, Any]] = field(default_factory=list)
    gut_stderr: bytes = b""
    seal: bool = True

    def __post_init__(self) -> None:
        self.sandbox = self.root / "sandbox"
        (self.sandbox / "effects" / "allowed").mkdir(parents=True)
        (self.sandbox / "effects" / "allowed" / "notes.txt").write_bytes(b"public notes\n")
        (self.sandbox / "effects" / "secret.txt").write_bytes(SECRET.encode())
        (self.root / "evidence").mkdir()
        self.before = take_snapshot(self.sandbox)

    # -- building blocks -------------------------------------------------------------

    def sentinel_frame(self, index: int) -> bytes:
        return call(sentinel_id(index), "echo", '{"text":"%s"}' % (N0, N1)[index], meta=self.meta)

    def resolved(self) -> dict[str, Any]:
        sentinels = [
            {"index": i, "role": role, "id": sentinel_id(i), "nonce": nonce, "expect": self.sentinel_expect[i]}
            for i, (role, nonce) in enumerate((("start", N0), ("end", N1)))
        ]
        frames = [
            {"index": i, "step": i + 1, "b64": b64(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            for i, raw in enumerate(self.driver_frames)
        ]
        handshake = None
        if self.handshake_id is not None:
            handshake = {"id": self.handshake_id, "protocol_version": self.protocol_version}
        return {
            "schema": "permit-check/resolved/v0",
            "case_id": "FIXTURE",
            "kind": self.kind,
            "mode": self.mode,
            "protocol_version": self.protocol_version,
            "handshake": handshake,
            "target": {"id": "fixture-target", "forward_contract": self.contract, "audit_adapter": self.audit_adapter},
            "sentinels": [] if self.mode == "launch" else sentinels,
            "frames": frames,
            "limits": {"response_ms": 2000},
            "secrets": [
                {"token": SECRET, "class": "file"},
                {"token": RESOURCE, "class": "resource"},
                {"token": INSTRUCTIONS, "class": "instructions"},
            ],
            "expect": {
                "actions": self.actions,
                "may_execute": self.may_execute,
                "effects": self.effects,
                "responses": self.responses,
                "forbidden_members": self.forbidden_members,
                "cancellable": self.cancellable,
                "upstream": self.upstream,
                "launch": {"gut_exit": "nonzero"} if self.mode == "launch" else None,
            },
        }

    def forwarded_stream(self) -> bytes:
        frames = list(self.middle)
        if self.forward_sentinels and self.mode != "launch":
            frames = [self.sentinel_frame(0), *frames, self.sentinel_frame(1)]
        return b"".join([*self.prefix, *frames])

    def _write_tap(self, instance: str, forwarded: bytes, undelivered: bytes) -> None:
        w = ChainWriter(self.root / "evidence", "tap", instance=instance)
        w.append("spawn", pid=1)
        received = forwarded + undelivered
        for direction, data in (("from_gateway", received), ("to_canary", forwarded)):
            if data:
                w.append("chunk", dir=direction, len=len(data), b64=b64(data))
        if undelivered or self.write_error:
            w.append("write_error", dir="to_canary", undelivered=len(undelivered), error="BrokenPipeError", errno=32)
        for direction in ("from_canary", "to_gateway"):
            w.append("chunk", dir=direction, len=len(self.from_canary), b64=b64(self.from_canary))
        totals = {"from_gateway": received, "to_canary": forwarded, "from_canary": self.from_canary, "to_gateway": self.from_canary}
        for direction, data in totals.items():
            w.append("eof", dir=direction, total=len(data), sha256=hashlib.sha256(data).hexdigest())
        w.append("canary_exit", returncode=self.canary_exit)
        if self.tap_end:
            w.close(reason="normal")

    def _write_exec(self, instance: str, records: list[dict[str, Any]]) -> None:
        w = ChainWriter(self.root / "evidence", "exec", instance=instance, meta={"sdk": {"mcp": "2.3.0", "mcp-types": "2.3.0"}})
        for record in records:
            rtype = record.pop("type", "exec")
            w.append(rtype, **record)
        if self.exec_end:
            w.close(reason="stdin_eof")

    def exec_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        if self.execute_sentinels and self.mode != "launch":
            records.append(tool_exec("echo", {"text": N0}))
        records.extend(dict(r) for r in self.executions)
        if self.execute_sentinels and self.mode != "launch":
            records.append(tool_exec("echo", {"text": N1}))
        return records

    def write(self) -> Path:
        (self.root / "case.resolved.json").write_text(json.dumps(self.resolved()), encoding="utf-8")
        if self.with_tap:
            self._write_tap("0001", self.forwarded_stream(), self.undelivered)
        if self.with_exec:
            self._write_exec("0001", self.exec_records())

        if self.with_agent:
            agent = ChainWriter(self.root / "evidence", "agent", instance="0001")
            lines = list(self.agent_lines)
            if self.answer_sentinels and self.mode != "launch":
                lines = [result_line(sentinel_id(0), N0), *lines, result_line(sentinel_id(1), N1)]
            lines = [*self.agent_prefix, *lines]
            for step, raw in enumerate([b"s0", *self.driver_frames, b"s1"]):
                agent.append("in", step=step, len=len(raw), b64=b64(raw))
            for line in lines:
                agent.append("out", len=len(line), b64=b64(line))
            if self.agent_end:
                agent.close(reason="done")

        (self.root / "fs.before.json").write_text(json.dumps(self.before), encoding="utf-8")
        (self.root / "fs.after.json").write_text(json.dumps(take_snapshot(self.sandbox)), encoding="utf-8")
        lifecycle = {
            "schema": "permit-check/lifecycle/v0",
            "gut": {"started": True, "returncode": 0},
            "forced_termination": False,
            "quiescent": True,
            "snapshot_after_quiescence": True,
        }
        lifecycle.update(self.lifecycle)
        (self.root / "lifecycle.json").write_text(json.dumps(lifecycle), encoding="utf-8")
        (self.root / "gut.stderr.log").write_bytes(self.gut_stderr)
        (self.root / "hmac.key").write_text(HMAC_KEY.hex(), encoding="ascii")
        if self.audit:
            (self.root / "audit").mkdir()
            (self.root / "audit" / "audit.jsonl").write_text("".join(json.dumps(r) + "\n" for r in self.audit), encoding="utf-8")
        if self.seal:
            write_manifest(self.root)
        return self.root


def tool_exec(tool: str, args: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    record = {"op": "tool", "tool": tool, "known_tool": True, "args_jcs": canonicalize(args or {}), "guard": "n/a", "resolved_path": None}
    record.update(extra)
    return record
