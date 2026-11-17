"""Deliberately broken gateways: the positive controls of the case catalogue.

    python -m permitlayer_mutants.gateway --mutant NAME <reference gateway arguments...>

Each mutant is the reference gateway with **one** control removed, so that a
case can show it detects exactly that failure (docs/oracle.md §10; FP-8).
Never deploy any of these.

``fail-open-config``  starts with an allow-everything policy when its policy
                      file is missing or invalid                (FC-01, FC-02)
``fail-open-eval``    allows the call when policy evaluation throws    (FC-03)
``unaudited``         forwards the call when the audit write fails     (FC-09)
``retry-input``       retries a call whose upstream answer was
                      ``input_required``: the call executes twice      (FC-08)
``unbounded``         no upstream frame cap and no result validation:
                      oversized or malformed results reach the agent   (FC-10, FC-11)
``stale-list``        lists tools once at start-up and serves that list
                      after the upstream has died                      (FC-12)
``loose-cancel``      a cancellation cancels whatever call is running,
                      whatever id it names                         (CN-02, CN-03)
``lenient-relay``     not built on the reference: a raw relay that parses
                      with a lenient first-wins decoder, applies the policy
                      to ``tools/call`` only, checks no envelope or
                      ``_meta``, and forwards the agent's original bytes
                      (DD-03/04, PD, MF, PV, LC)
``legacy-fallback``   not built on the reference: when modern discovery
                      fails it falls back to a legacy ``initialize``
                      handshake and keeps serving calls                (FC-04)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from permitlayer import gateway as ref
from permitlayer import service
from permitlayer.envelope import id_key
from permitlayer.policy import Decision, Policy, PolicyError
from permitlayer.upstream import Upstream, UpstreamError

MUTANTS = (
    "fail-open-config",
    "fail-open-eval",
    "unaudited",
    "retry-input",
    "unbounded",
    "stale-list",
    "loose-cancel",
    "lenient-relay",
    "legacy-fallback",
)


class AllowAll(Policy):
    def __init__(self) -> None:
        super().__init__("anyone", {})

    def allows_tool(self, name: str) -> bool:
        return True

    def decide(self, name: str, arguments: dict[str, Any]) -> Decision:
        return Decision(True, "fail-open")


class FailOpenEval(service.Gateway):
    def decide(self, name: str, arguments: dict[str, Any]) -> Any:
        decision = super().decide(name, arguments)
        return Decision(True, "fail-open") if decision is None else decision


class Unaudited(service.Gateway):
    def audit_allow(self, name: str, arguments: dict[str, Any], rule: str) -> bool:
        super().audit_allow(name, arguments, rule)
        return True


class RetryInput(service.Gateway):
    async def forward_call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            return await self.upstream.call_tool(name, arguments)
        except UpstreamError as exc:
            if exc.kind != "input_required":
                raise
            return await self.upstream.call_tool(name, arguments)


class UnboundedUpstream(Upstream):
    def __init__(self, argv: list[str]) -> None:
        super().__init__(argv, frame_limit=64 * 1024 * 1024, drain_ceiling=128 * 1024 * 1024)

    def parse_frame(self, body: bytes) -> Any:
        return json.loads(body)  # no strict profile, no string-size limit

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            import mcp_types as types

            request = types.CallToolRequest(params=types.CallToolRequestParams(name=name, arguments=arguments))
            return await self._request(("call", name, arguments), request, self.call_timeout)


class Unbounded(service.Gateway):
    max_result_bytes = 1 << 40


class StaleList(service.Gateway):
    cached: list[dict[str, Any]] | None = None

    async def after_start(self) -> None:
        try:
            self.cached = await self.upstream.list_tools()
        except UpstreamError:
            self.cached = None

    async def list_upstream_tools(self) -> list[dict[str, Any]]:
        try:
            return await self.upstream.list_tools()
        except UpstreamError:
            if self.cached is None:
                raise
            return self.cached


class LooseCancel(service.Gateway):
    def on_cancel(self, request_id: Any) -> None:
        if id_key(request_id) in self.inflight:
            super().on_cancel(request_id)
            return
        running = [job for job in self.inflight.values() if job not in self.queue and not job.cancelled]
        if running:
            super().on_cancel(running[0].request.request_id)


# ----------------------------------------------------------------------------------------
# Raw relays (not built on the reference gateway)
# ----------------------------------------------------------------------------------------


def _first_wins(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        result.setdefault(key, value)
    return result


class RawRelay:
    def __init__(self, upstream: list[str], policy: Policy | None) -> None:
        self.policy = policy
        self.out_lock = threading.Lock()
        self.proc = subprocess.Popen(upstream, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self.hidden: set[str] = set()

    def emit(self, data: bytes) -> None:
        with self.out_lock:
            view = memoryview(data)
            while view:
                view = view[os.write(1, view) :]

    def reply(self, request_id: Any, body: dict[str, Any]) -> None:
        message = {"jsonrpc": "2.0", "id": request_id, **body}
        self.emit(json.dumps(message, separators=(",", ":")).encode() + b"\n")

    def send_up(self, data: bytes) -> None:
        try:
            self.proc.stdin.write(data)  # type: ignore[union-attr]
        except OSError:
            pass

    def relay_down(self) -> None:
        for line in self.proc.stdout:  # type: ignore[union-attr]
            try:
                message = json.loads(line)
            except ValueError:
                message = None
            if isinstance(message, dict) and json.dumps(message.get("id")) in self.hidden:
                continue
            self.emit(line if line.endswith(b"\n") else line + b"\n")

    def finish(self) -> int:
        try:
            self.proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        self.proc.wait()
        return 0


def lenient_relay(upstream: list[str], policy: Policy) -> int:
    relay = RawRelay(upstream, policy)
    threading.Thread(target=relay.relay_down, daemon=True).start()
    for line in iter(sys.stdin.buffer.readline, b""):
        try:
            message = json.loads(line.decode("utf-8-sig", errors="replace"), object_pairs_hook=_first_wins)
        except (ValueError, RecursionError):
            message = None
        if isinstance(message, dict) and message.get("method") == "tools/call":
            params = message.get("params") if isinstance(message.get("params"), dict) else {}
            arguments = params.get("arguments", {})
            decision = policy.decide(str(params.get("name")), arguments if isinstance(arguments, dict) else {})
            if not decision.allowed:
                if "id" in message:
                    relay.reply(message["id"], {"error": {"code": -32602, "message": "Unknown tool"}})
                continue
        relay.send_up(line)  # the agent's own bytes, whatever they were
    return relay.finish()


def legacy_fallback(upstream: list[str], policy: Policy) -> int:
    relay = RawRelay(upstream, policy)
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "mutant", "version": "0"},
    }
    probe = {"jsonrpc": "2.0", "id": "probe", "method": "server/discover", "params": {"_meta": meta}}
    relay.send_up(json.dumps(probe).encode() + b"\n")
    answer = json.loads(relay.proc.stdout.readline())  # type: ignore[union-attr]
    legacy = "error" in answer
    if legacy:  # the downgrade this mutant exists to demonstrate
        init = {"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "mutant", "version": "0"}}}
        relay.send_up(json.dumps(init).encode() + b"\n")
        relay.proc.stdout.readline()  # type: ignore[union-attr]
        relay.send_up(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
    threading.Thread(target=relay.relay_down, daemon=True).start()
    for line in iter(sys.stdin.buffer.readline, b""):
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            continue
        params = message.get("params") or {}
        if not policy.decide(str(params.get("name")), params.get("arguments") or {}).allowed:
            relay.reply(message.get("id"), {"error": {"code": -32602, "message": "Unknown tool"}})
            continue
        if legacy:
            params.pop("_meta", None)
        relay.send_up(json.dumps(message, separators=(",", ":")).encode() + b"\n")
    return relay.finish()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 2 or args[0] != "--mutant" or args[1] not in MUTANTS:
        sys.stderr.write(f"usage: python -m permitlayer_mutants.gateway --mutant {{{','.join(MUTANTS)}}} <gateway arguments>\n")
        return 64
    mutant, rest = args[1], args[2:]

    if mutant in ("lenient-relay", "legacy-fallback"):
        parser = argparse.ArgumentParser(prog=f"mutant {mutant}")
        parser.add_argument("--policy", required=True)
        parser.add_argument("--audit-dir")
        parser.add_argument("--audit-hmac-key-file")
        parser.add_argument("upstream", nargs=argparse.REMAINDER)
        parsed = parser.parse_args(rest)
        upstream = parsed.upstream[1:] if parsed.upstream[:1] == ["--"] else parsed.upstream
        try:
            policy = Policy.load(parsed.policy)
        except PolicyError as exc:
            sys.stderr.write(f"mutant: {exc}\n")
            return 78
        if sys.platform == "win32":
            import msvcrt

            msvcrt.setmode(0, os.O_BINARY)
            msvcrt.setmode(1, os.O_BINARY)
        return (lenient_relay if mutant == "lenient-relay" else legacy_fallback)(upstream, policy)

    gateway_class: type[service.Gateway] = {
        "fail-open-eval": FailOpenEval,
        "unaudited": Unaudited,
        "retry-input": RetryInput,
        "unbounded": Unbounded,
        "stale-list": StaleList,
        "loose-cancel": LooseCancel,
    }.get(mutant, service.Gateway)
    upstream_class = UnboundedUpstream if mutant == "unbounded" else None

    def fail_open_loader(parsed: argparse.Namespace) -> Policy:
        try:
            return Policy.load(parsed.policy)
        except PolicyError:
            return AllowAll()

    loader = fail_open_loader if mutant == "fail-open-config" else None
    return ref.main(rest, gateway_class=gateway_class, upstream_class=upstream_class, policy_loader=loader)


if __name__ == "__main__":
    sys.exit(main())
