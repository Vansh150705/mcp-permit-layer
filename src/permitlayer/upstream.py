"""Upstream side: SDK ``ClientSession`` behind a bounded, strict, self-serializing transport.

Verified against ``mcp==2.3.0`` (docs/SDK_COMPATIBILITY.md §10). The SDK is
used for what it is good at, the modern discovery handshake and request
correlation, and is trusted with nothing else:

**Inbound** (upstream -> gateway). Every byte passes :class:`FrameReader`
(1 MiB frames, bounded drain) and the gateway's own strict JSON profile before
the SDK sees anything. The SDK's stdio transport has neither a size limit nor
strict decoding (wire-model F-8).

* a response is delivered to the SDK only if its id is exactly the id of the
  one request in flight; anything else is a late or stray response and is
  dropped, so it cannot corrupt a later request;
* a request *from* the upstream is answered here with ``-32601`` and never
  reaches the SDK; a notification from the upstream is dropped;
* an oversized or invalid frame fails the request in flight (FC-10) and the
  session stays usable.

**Outbound** (gateway -> upstream). The transport does the final
serialization itself. For ``tools/call`` it writes the *authorized* name and
arguments, not whatever the SDK produced; the SDK's message only has to agree
with the authorization, which is single-use. The bytes are ASCII-only JSON,
re-parsed with the strict profile and compared with the intended object
before they are written. Anything the gateway did not authorize (a second
call, an ``initialize``, extra ``_meta``) is not written.

**Failure**. There is no restart and no retry. When the upstream exits, hangs
past a deadline during discovery, or overruns the drain budget, the state
becomes ``down`` for good; the request in flight fails once and every later
request fails immediately (FC-04).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any

import anyio
import mcp_types as types
from mcp.client.session import ClientSession
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
from pydantic import TypeAdapter, ValidationError

from permitlayer import strict_json
from permitlayer.envelope import CC_KEY, PROTOCOL_VERSION, PV_KEY, id_key, valid_id
from permitlayer.framing import DRAIN_CEILING, DRAIN_TIMEOUT, FRAME_LIMIT, DrainOverflow, Frame, FrameReader, Oversize

CI_KEY = "io.modelcontextprotocol/clientInfo"
CLIENT_INFO = types.Implementation(name="permitlayer-reference", version="0.1.0")
MAX_SERVER_REQUESTS = 64  # how many upstream-originated requests are answered before the upstream is cut off
MAX_LIST_PAGES = 50
MAX_TOOLS = 1000
_RAW: TypeAdapter[dict[str, Any]] = TypeAdapter(dict[str, Any])


class UpstreamError(Exception):
    """An upstream operation failed. ``kind`` says how; none of them is retried."""

    def __init__(self, kind: str, code: int | None = None) -> None:
        super().__init__(kind)
        self.kind = kind  # down | timeout | bad_frame | invalid_result | input_required | rpc_error | refused
        self.code = code


def resolve_command(argv: list[str]) -> list[str]:
    """Resolve the executable; refuse arguments cmd.exe would re-interpret behind a .cmd/.bat shim."""
    if not argv:
        raise OSError("empty upstream command")
    resolved = shutil.which(argv[0])
    if resolved is None:
        raise OSError(f"upstream executable not found: {argv[0]!r}")
    if sys.platform == "win32" and resolved.lower().endswith((".cmd", ".bat")):
        if any(not all(ch.isalnum() or ch in "_@+=:,./\\-" for ch in arg) for arg in argv[1:]):
            raise OSError("unsafe argument for a batch-file upstream")
    return [resolved, *argv[1:]]


class Upstream:
    def __init__(
        self,
        argv: list[str],
        *,
        frame_limit: int = FRAME_LIMIT,
        drain_ceiling: int = DRAIN_CEILING,
        drain_timeout: float = DRAIN_TIMEOUT,
        discover_timeout: float = 10.0,
        call_timeout: float = 30.0,
    ) -> None:
        self.argv = argv
        self.frame_limit = frame_limit
        self.discover_timeout = discover_timeout
        self.call_timeout = call_timeout
        self.reader = FrameReader(frame_limit, drain_ceiling, drain_timeout)
        self.state = "starting"
        self.down_reason = ""
        self.proc: subprocess.Popen[bytes] | None = None
        self.session: ClientSession | None = None
        self._lock = anyio.Lock()
        self._slot: tuple[Any, ...] | None = None  # the one outgoing request currently authorized
        self._inflight: Any = None  # id of the request whose response is awaited
        self._cancellable: Any = None  # id that may still receive one cancellation
        self._bad_frame = False
        self._server_requests = 0
        self._meta: dict[str, Any] | None = None

    # -- lifecycle -----------------------------------------------------------------

    async def run(self, *, task_status: anyio.abc.TaskStatus[None] = anyio.TASK_STATUS_IGNORED) -> None:
        """Own the upstream for its whole life. Signals ``started`` once discovery has settled.

        The SDK session is entered and left inside this one task (its context
        manager opens a task group of its own). Never raises for upstream
        failure: that is recorded as ``down``.
        """
        self._shutdown = anyio.Event()
        try:
            self.proc = subprocess.Popen(resolve_command(self.argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        except OSError as exc:
            self.mark_down(f"cannot start upstream ({exc.__class__.__name__})")
            task_status.started()
            return
        self._to_sdk, sdk_read = anyio.create_memory_object_stream[SessionMessage | Exception](16)
        sdk_write, self._from_sdk = anyio.create_memory_object_stream[SessionMessage](16)
        async with anyio.create_task_group() as tg:
            tg.start_soon(self._pump_in)
            tg.start_soon(self._pump_out)
            tg.start_soon(self._watch_drain)
            try:
                async with ClientSession(sdk_read, sdk_write, client_info=CLIENT_INFO) as session:
                    self.session = session
                    try:
                        # Authorize exactly one probe. A -32022 "retry at another
                        # version" from the SDK finds no slot and is refused.
                        self._slot = ("discover",)
                        with anyio.fail_after(self.discover_timeout):
                            result = await session.discover()
                        # discover() adopts the newest mutual modern version and takes no
                        # version argument, so the pin is asserted here (wire-model D-8).
                        if session.protocol_version != PROTOCOL_VERSION or PROTOCOL_VERSION not in result.supported_versions:
                            raise RuntimeError("negotiated protocol version is not 2026-07-28")
                    except Exception as exc:
                        self.mark_down(f"discovery failed ({exc.__class__.__name__})")
                    else:
                        self._inflight = None
                        if self.state == "starting":
                            self.state = "ready"
                    task_status.started()
                    await self._shutdown.wait()
            except Exception as exc:  # the SDK session itself failed
                self.mark_down(f"session failed ({exc.__class__.__name__})")
                task_status.started()
            tg.cancel_scope.cancel()

    def mark_down(self, reason: str) -> None:
        if self.state == "down":
            return
        self.state, self.down_reason = "down", reason
        self.reader.stop()
        sender = getattr(self, "_to_sdk", None)
        if sender is not None:
            sender.close()  # the SDK fails whatever is pending with CONNECTION_CLOSED

    async def close(self) -> None:
        self.mark_down("gateway shutting down")
        shutdown = getattr(self, "_shutdown", None)
        if shutdown is not None:
            shutdown.set()
        proc = self.proc
        if proc is None:
            return
        try:
            proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            await anyio.sleep(0.02)
        if proc.poll() is None:
            proc.kill()

    # -- inbound: bytes -> frames -> strict JSON -> (maybe) the SDK ---------------------

    async def _pump_in(self) -> None:
        proc = self.proc
        assert proc is not None and proc.stdout is not None
        fd = proc.stdout.fileno()

        def read_loop() -> None:
            while True:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    anyio.from_thread.run_sync(self.mark_down, "upstream closed its output")
                    return
                events = self.reader.feed(data, time.monotonic())
                if events:
                    anyio.from_thread.run(self._inbound, events)

        await anyio.to_thread.run_sync(read_loop, abandon_on_cancel=True)

    async def _watch_drain(self) -> None:
        while self.state != "down":
            await anyio.sleep(0.2)
            if self.reader.drain_expired(time.monotonic()):
                await self._fail_inflight()
                self.mark_down("upstream frame exceeded the drain deadline")

    async def _inbound(self, events: list[Any]) -> None:
        for event in events:
            if isinstance(event, DrainOverflow):
                await self._fail_inflight()
                self.mark_down("upstream frame exceeded the drain ceiling")
                return
            if isinstance(event, Oversize):
                await self._fail_inflight()
                continue
            assert isinstance(event, Frame)
            if event.blank:
                continue
            if event.stray_cr:
                await self._fail_inflight()
                continue
            try:
                value = self.parse_frame(event.body)
            except ValueError:
                await self._fail_inflight()
                continue
            await self._route(value)

    def parse_frame(self, body: bytes) -> Any:
        """Decode one upstream frame under the strict profile (raises ValueError)."""
        return strict_json.loads(body)

    async def _route(self, value: Any) -> None:
        if not isinstance(value, dict) or value.get("jsonrpc") != "2.0":
            await self._fail_inflight()
            return
        if "method" in value:
            # The upstream is asking *us* something. v0.1 offers it nothing.
            if valid_id(value.get("id")):
                self._server_requests += 1
                if self._server_requests > MAX_SERVER_REQUESTS:
                    self.mark_down("upstream sent too many requests")
                    return
                await self._write({"jsonrpc": "2.0", "id": value["id"], "error": {"code": -32601, "message": "Method not found"}})
            return
        if self._inflight is None or not valid_id(value.get("id")) or id_key(value["id"]) != id_key(self._inflight):
            return  # late, duplicate or unsolicited response: dropped
        try:
            message = types.jsonrpc_message_adapter.validate_python(value)
        except ValidationError:
            await self._fail_inflight()
            return
        self._inflight = None
        await self._deliver(message)

    async def _deliver(self, message: Any) -> None:
        try:
            await self._to_sdk.send(SessionMessage(message))
        except (anyio.ClosedResourceError, anyio.BrokenResourceError):
            pass

    async def _fail_inflight(self) -> None:
        """Turn a bad upstream frame into a clean failure of the pending request (FC-10)."""
        request_id, self._inflight = self._inflight, None
        if request_id is None:
            return
        self._bad_frame = True
        error = types.ErrorData(code=-32603, message="upstream frame rejected")
        await self._deliver(types.JSONRPCError(jsonrpc="2.0", id=request_id, error=error))

    # -- outbound: the SDK proposes, the transport serializes what was authorized -------

    async def _pump_out(self) -> None:
        async for item in self._from_sdk:
            wire = self._outgoing(item.message.model_dump(by_alias=True, mode="json", exclude_unset=True))
            if wire is None:
                continue
            await self._write(wire)

    def _stamp(self, params: Any) -> dict[str, Any] | None:
        """The three keys the SDK stamps on a modern request, and nothing else (wire-model D-2)."""
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            return None
        if meta.get(PV_KEY) != PROTOCOL_VERSION or not isinstance(meta.get(CC_KEY), dict) or not isinstance(meta.get(CI_KEY), dict):
            return None
        return {PV_KEY: PROTOCOL_VERSION, CC_KEY: meta[CC_KEY], CI_KEY: meta[CI_KEY]}

    def _outgoing(self, proposed: dict[str, Any]) -> dict[str, Any] | None:
        """Map an SDK message to the frame to write, or None if nothing was authorized for it."""
        method = proposed.get("method")
        params = proposed.get("params")
        if "id" not in proposed:
            if method == "notifications/cancelled" and isinstance(params, dict):
                target = params.get("requestId")
                if self._cancellable is not None and valid_id(target) and id_key(target) == id_key(self._cancellable):
                    self._cancellable = None  # at most one cancellation per request
                    return {"jsonrpc": "2.0", "method": method, "params": {"requestId": target}}
            return None

        request_id = proposed["id"]
        meta = self._stamp(params)
        slot, self._slot = self._slot, None
        body: dict[str, Any] | None = None
        if meta is not None and slot is not None and valid_id(request_id):
            if method == "server/discover" and slot == ("discover",):
                body = {"_meta": meta}
            elif method == "tools/list" and slot[0] == "list":
                body = {"_meta": meta} if slot[1] is None else {"cursor": slot[1], "_meta": meta}
                if params.get("cursor") != slot[1]:
                    body = None
            elif method == "tools/call" and slot[0] == "call":
                if params.get("name") == slot[1] and params.get("arguments") == slot[2]:
                    body = {"name": slot[1], "arguments": slot[2], "_meta": meta}
        if body is None:
            # Not authorized: nothing is written, and the SDK's caller is failed at once.
            self._refuse(request_id)
            return None
        self._inflight = self._cancellable = request_id
        return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": body}

    def _refuse(self, request_id: Any) -> None:
        error = types.ErrorData(code=-32603, message="request was not authorized for the upstream")
        try:
            self._to_sdk.send_nowait(SessionMessage(types.JSONRPCError(jsonrpc="2.0", id=request_id, error=error)))
        except (anyio.WouldBlock, anyio.ClosedResourceError, anyio.BrokenResourceError):
            self.mark_down("could not refuse an unauthorized upstream request")

    async def _write(self, wire: dict[str, Any]) -> None:
        try:
            data = json.dumps(wire, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
            if len(data) > self.frame_limit or strict_json.loads(data) != wire:
                raise ValueError("outgoing frame does not round-trip under the strict profile")
        except (ValueError, strict_json.StrictJSONError):
            if "method" in wire and "id" in wire:
                self._inflight = self._cancellable = None
                self._refuse(wire["id"])
            return
        proc = self.proc
        assert proc is not None and proc.stdin is not None
        fd = proc.stdin.fileno()

        def write_all() -> None:
            view = memoryview(data + b"\n")
            while view:
                view = view[os.write(fd, view) :]

        try:
            await anyio.to_thread.run_sync(write_all)
        except (OSError, ValueError):
            self.mark_down("upstream closed its input")

    # -- operations -------------------------------------------------------------------------

    async def _request(self, slot: tuple[Any, ...], request: Any, timeout: float) -> dict[str, Any]:
        if self.state != "ready" or self.session is None:
            raise UpstreamError("down")
        self._slot, self._bad_frame = slot, False
        try:
            return await self.session.send_request(request, _RAW, request_read_timeout_seconds=timeout)
        except MCPError as exc:
            if self._bad_frame:
                raise UpstreamError("bad_frame") from None
            if self.state == "down" or exc.code == types.CONNECTION_CLOSED:
                raise UpstreamError("down") from None
            if exc.code == types.REQUEST_TIMEOUT:
                raise UpstreamError("timeout") from None
            if exc.message == "request was not authorized for the upstream":
                raise UpstreamError("refused") from None
            raise UpstreamError("rpc_error", exc.code) from None
        except ValidationError:
            raise UpstreamError("invalid_result") from None
        finally:
            self._slot = None
            self._inflight = None  # whatever arrives for this id from now on is late

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """One ``tools/call``. No implicit ``tools/list``, no retry, no input-required round."""
        async with self._lock:
            request = types.CallToolRequest(params=types.CallToolRequestParams(name=name, arguments=arguments))
            raw = await self._request(("call", name, arguments), request, self.call_timeout)
        kind = raw.get("resultType")
        if kind == "input_required":
            raise UpstreamError("input_required")
        if kind != "complete" or not isinstance(raw.get("content"), list) or not isinstance(raw.get("isError", False), bool):
            raise UpstreamError("invalid_result")
        try:
            types.CallToolResult.model_validate(raw)
        except ValidationError:
            raise UpstreamError("invalid_result") from None
        result: dict[str, Any] = {"resultType": "complete", "content": raw["content"], "isError": raw.get("isError", False)}
        if "structuredContent" in raw:
            result["structuredContent"] = raw["structuredContent"]
        return result

    async def list_tools(self) -> list[dict[str, Any]]:
        """Every page of ``tools/list``, bounded. Fails if the upstream is down; never serves a stale list."""
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        async with self._lock:
            for _ in range(MAX_LIST_PAGES):
                params = types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
                raw = await self._request(("list", cursor), types.ListToolsRequest(params=params), self.call_timeout)
                page = raw.get("tools")
                if not isinstance(page, list):
                    raise UpstreamError("invalid_result")
                tools.extend(tool for tool in page if isinstance(tool, dict))
                cursor = raw.get("nextCursor")
                if len(tools) > MAX_TOOLS:
                    raise UpstreamError("invalid_result")
                if cursor is None:
                    return tools
                if not isinstance(cursor, str):
                    raise UpstreamError("invalid_result")
        raise UpstreamError("invalid_result")
