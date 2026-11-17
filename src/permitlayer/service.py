"""The reference gateway at run time: reader, bounded queue, worker, upstream (see ``gateway.py``).

Imported only after the configuration has been validated, so that refusing
a bad policy (FC-01, FC-02) never waits for the MCP SDK to load.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import anyio

from permitlayer import envelope as env
from permitlayer import strict_json
from permitlayer.audit import AuditError, AuditLog
from permitlayer.framing import DrainOverflow, Frame, FrameReader, Oversize
from permitlayer.policy import TOOL_NAME, Policy
from permitlayer.upstream import Upstream, UpstreamError

QUEUE_LIMIT = 32
MAX_RESULT_BYTES = 1024 * 1024
SERVER_INFO = {"name": "permitlayer-reference", "version": "0.1.0"}
EXIT_DRAIN = 2


@dataclass
class Job:
    request: env.Request
    cancel: anyio.CancelScope = field(default_factory=anyio.CancelScope)
    cancelled: bool = False


class Gateway:
    def __init__(self, policy: Policy, audit: AuditLog, upstream: Upstream, *, policy_fault: str | None = None) -> None:
        self.policy = policy
        self.audit = audit
        self.upstream = upstream
        self.policy_fault = policy_fault  # test hook for FC-03
        self.queue: deque[Job] = deque()
        self.inflight: dict[tuple[str, Any], Job] = {}
        self.wakeup = anyio.Event()
        self.reading_done = False
        self.exit_code = 0

    # -- output ----------------------------------------------------------------------

    def write(self, message: dict[str, Any]) -> None:
        data = json.dumps(message, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
        view = memoryview(data)
        while view:
            view = view[os.write(1, view) :]

    def reply(self, request_id: Any, *, result: dict[str, Any] | None = None, code: int = 0, message: str = "", data: Any = None) -> None:
        out: dict[str, Any] = {"jsonrpc": "2.0"}
        if request_id is not env.NO_ID:
            out["id"] = request_id
        if result is not None:
            out["result"] = result
        else:
            error: dict[str, Any] = {"code": code, "message": message}
            if data is not None:
                error["data"] = data
            out["error"] = error
        self.write(out)

    def note(self, decision: str, rule: str, **extra: Any) -> bool:
        try:
            self.audit.write(decision, rule=rule, **extra)
            return True
        except AuditError:
            return False

    # -- reader -------------------------------------------------------------------------

    def on_frame(self, frame: Frame) -> None:
        if frame.blank:
            self.note("drop", "F-4")
            return
        if frame.stray_cr:
            self.reply(env.NO_ID, code=env.PARSE_ERROR, message="Parse error: stray carriage return")
            return
        try:
            value = strict_json.loads(frame.body)
        except strict_json.StrictJSONError as exc:
            self.reply(env.NO_ID, code=env.PARSE_ERROR, message=f"Parse error ({exc.rule})")
            return
        outcome = env.classify(value)
        if isinstance(outcome, env.Reject):
            self.reply(outcome.request_id, code=outcome.code, message=outcome.message, data=outcome.data)
        elif isinstance(outcome, env.Drop):
            self.note("drop", "M-class", reason=outcome.reason)
        elif isinstance(outcome, env.Cancel):
            self.on_cancel(outcome.request_id)
        else:
            self.enqueue(outcome)

    def enqueue(self, request: env.Request) -> None:
        key = env.id_key(request.request_id)
        if key in self.inflight:
            self.reply(request.request_id, code=env.INVALID_REQUEST, message="Invalid Request: id already in flight")
            return
        if len(self.queue) >= QUEUE_LIMIT:
            self.reply(request.request_id, code=env.INTERNAL_ERROR, message="Internal error: too many queued requests")
            return
        job = Job(request)
        self.inflight[key] = job
        self.queue.append(job)
        self.wakeup.set()

    def on_cancel(self, request_id: Any) -> None:
        job = self.inflight.get(env.id_key(request_id))
        if job is None or job.cancelled:
            self.note("drop", "CN-4", reason="cancellation matches nothing in flight")
            return
        job.cancelled = True
        if job in self.queue:
            self.queue.remove(job)
            del self.inflight[env.id_key(request_id)]
        job.cancel.cancel()

    async def read_agent(self, reader: FrameReader) -> None:
        stdin = sys.stdin.buffer.fileno()
        while True:
            data = await anyio.to_thread.run_sync(os.read, stdin, 65536, abandon_on_cancel=True)
            if not data:
                tail = reader.at_eof()
                if tail is not None:
                    self.reply(env.NO_ID, code=env.PARSE_ERROR, message="Parse error: unterminated frame")
                break
            for event in reader.feed(data, time.monotonic()):
                if isinstance(event, Frame):
                    self.on_frame(event)
                elif isinstance(event, Oversize):
                    self.reply(env.NO_ID, code=env.PARSE_ERROR, message="Parse error: frame exceeds 1 MiB")
                elif isinstance(event, DrainOverflow):
                    self.drain_failed()
                    return
        self.reading_done = True
        self.wakeup.set()

    def drain_failed(self) -> None:
        self.reply(env.NO_ID, code=env.PARSE_ERROR, message="Parse error: oversized frame never terminated")
        self.exit_code = EXIT_DRAIN
        self.reading_done = True
        self.wakeup.set()

    async def watch_drain(self, reader: FrameReader, reader_scope: anyio.CancelScope) -> None:
        while not self.reading_done:
            await anyio.sleep(0.1)
            if reader.drain_expired(time.monotonic()):
                reader.stop()
                self.drain_failed()
                reader_scope.cancel()
                return

    # -- decision points (one method each, so a test mutant can disable exactly one) ------

    max_result_bytes = MAX_RESULT_BYTES

    def decide(self, name: str, arguments: dict[str, Any]) -> Any:
        """The policy decision, or None when evaluating it failed (FC-03: the caller denies)."""
        try:
            if self.policy_fault is not None and self.policy_fault in arguments.values():
                raise RuntimeError("injected policy-evaluation fault")
            return self.policy.decide(name, arguments)
        except Exception:
            return None

    def audit_allow(self, name: str, arguments: dict[str, Any], rule: str) -> bool:
        """Record an allow decision. False means the record was not written (FC-09: deny)."""
        return self.note("allow", rule, tool=name, arguments=arguments)

    async def forward_call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return await self.upstream.call_tool(name, arguments)

    async def list_upstream_tools(self) -> list[dict[str, Any]]:
        return await self.upstream.list_tools()

    async def after_start(self) -> None:
        """Called once the upstream has settled, before the first agent frame is read."""

    # -- worker ---------------------------------------------------------------------------

    async def work(self) -> None:
        while True:
            if not self.queue:
                if self.reading_done:
                    return
                self.wakeup = anyio.Event()
                await self.wakeup.wait()
                continue
            job = self.queue.popleft()
            with job.cancel:
                response = await self.serve(job.request)
                if not job.cancelled:
                    self.reply(job.request.request_id, **response)
            self.inflight.pop(env.id_key(job.request.request_id), None)

    async def serve(self, request: env.Request) -> dict[str, Any]:
        if request.method == "server/discover":
            return {
                "result": {
                    "resultType": "complete",
                    "supportedVersions": [env.PROTOCOL_VERSION],
                    "capabilities": {"tools": {}},
                    "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO},
                }
            }
        if request.method == "tools/list":
            return await self.serve_list(request.params)
        return await self.serve_call(request.params)

    async def serve_list(self, params: dict[str, Any]) -> dict[str, Any]:
        if set(params) - {"_meta", "cursor"}:
            return {"code": env.INVALID_PARAMS, "message": "Invalid params"}
        if "cursor" in params:
            return {"code": env.INVALID_PARAMS, "message": "Invalid params: pagination is not supported"}
        try:
            tools = await self.list_upstream_tools()
        except UpstreamError:
            # Fail closed: never answer from a stale or partial list.
            return {"code": env.INTERNAL_ERROR, "message": "Internal error: upstream unavailable"}
        visible = [
            tool
            for tool in tools
            if isinstance(tool.get("name"), str) and TOOL_NAME.match(tool["name"]) and self.policy.allows_tool(tool["name"])
        ]
        return {"result": {"resultType": "complete", "tools": visible}}

    async def serve_call(self, params: dict[str, Any]) -> dict[str, Any]:
        extra = set(params) - {"name", "arguments", "_meta"}
        if extra:
            return {"code": env.INVALID_PARAMS, "message": "Invalid params: unsupported member"}  # T-1, incl. MRTR
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not TOOL_NAME.match(name):
            return {"code": env.INVALID_PARAMS, "message": "Unknown tool"}  # T-2, M-9
        if not isinstance(arguments, dict):
            return {"code": env.INVALID_PARAMS, "message": "Invalid params: arguments must be an object"}  # T-3
        decision = self.decide(name, arguments)
        if decision is None:
            self.note("deny", "FC-03", tool=name, arguments=arguments)
            return {"code": env.INTERNAL_ERROR, "message": "Internal error"}
        if not decision.allowed:
            if not self.note("deny", decision.rule, tool=name, arguments=arguments):
                return {"code": env.INTERNAL_ERROR, "message": "Internal error"}
            if decision.unknown_tool:
                return {"code": env.INVALID_PARAMS, "message": f"Unknown tool: {name}"}  # D-4
            text = f"Denied by PermitLayer policy (rule {decision.rule})"
            return {"result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": text}]}}  # D-5
        if self.upstream.state != "ready":
            # Fail closed without pretending: an allow record for a call that cannot
            # be delivered would make the audit log claim something that never happened.
            self.note("deny", "FC-04", tool=name, arguments=arguments, reason="upstream unavailable")
            return {"code": env.INTERNAL_ERROR, "message": "Internal error: upstream unavailable"}
        if not self.audit_allow(name, arguments, decision.rule):
            return {"code": env.INTERNAL_ERROR, "message": "Internal error"}  # FC-09: nothing forwarded unaudited
        try:
            result = await self.forward_call(name, arguments)
        except UpstreamError as exc:
            self.note("upstream_error", exc.kind, tool=name)
            return {"code": env.INTERNAL_ERROR, "message": "Internal error: upstream call failed"}
        encoded = json.dumps(result, ensure_ascii=True, separators=(",", ":"))
        if len(encoded) > self.max_result_bytes:
            self.note("upstream_error", "result_too_large", tool=name)
            return {"code": env.INTERNAL_ERROR, "message": "Internal error: upstream result too large"}
        return {"result": result}


async def run(args: argparse.Namespace, policy: Policy, audit: AuditLog, gateway_class: type[Gateway] = None, upstream_class: type[Upstream] = None) -> int:  # type: ignore[assignment]
    upstream = (upstream_class or Upstream)(args.upstream)
    fault_kind, _, trigger = (args.test_fault or "").partition(":")
    gateway = (gateway_class or Gateway)(policy, audit, upstream, policy_fault=trigger if fault_kind == "policy_eval" else None)
    reader = FrameReader()
    async with anyio.create_task_group() as tg:
        await tg.start(upstream.run)
        if upstream.state != "ready":
            audit.write("upstream_down", rule="FC-04", reason=upstream.down_reason)
        await gateway.after_start()
        async with anyio.create_task_group() as inner:
            inner.start_soon(gateway.work)
            # Only reading is cancelled when the drain budget runs out (F-2): the
            # worker keeps going, so the call in hand finishes under its own timeout.
            with anyio.CancelScope() as reader_scope:
                tg.start_soon(gateway.watch_drain, reader, reader_scope)
                await gateway.read_agent(reader)
            gateway.reading_done = True
            gateway.wakeup.set()
        await upstream.close()
        tg.cancel_scope.cancel()
    return gateway.exit_code
