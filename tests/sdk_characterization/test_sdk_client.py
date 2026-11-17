"""Characterization of the pinned MCP SDK **client** (``ClientSession``, mcp==2.3.0).

The gateway's upstream side relies on each behaviour below (wire-model §8,
SDK_COMPATIBILITY §3, §10.2). The peer is scripted in-process over memory
streams, so every byte the session emits is visible.
"""

from __future__ import annotations

from typing import Any

import anyio
import mcp_types as types
import pytest
from mcp.client.session import ClientSession
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
from pydantic import TypeAdapter

pytestmark = pytest.mark.sdk

PV = "io.modelcontextprotocol/protocolVersion"
DISCOVER_OK = {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
LIST_OK = {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"}


class ScriptedPeer:
    """Answers each request the session sends using ``answer(method, params) -> result dict | ErrorData``."""

    def __init__(self, answer: Any, unprompted: list[dict[str, Any]] | None = None, after_discover: list[dict[str, Any]] | None = None) -> None:
        self.answer = answer
        self.unprompted = unprompted or []
        self.after_discover = after_discover or []
        self.sent: list[dict[str, Any]] = []  # everything the client wrote, as wire dicts
        self.to_client_send, self.to_client = anyio.create_memory_object_stream[SessionMessage | Exception](32)
        self.from_client, self.from_client_recv = anyio.create_memory_object_stream[SessionMessage](32)

    async def serve(self) -> None:
        for message in self.unprompted:
            await self.to_client_send.send(SessionMessage(types.jsonrpc_message_adapter.validate_python(message)))
        async for item in self.from_client_recv:
            wire = item.message.model_dump(by_alias=True, mode="json", exclude_unset=True)
            self.sent.append(wire)
            if "method" not in wire or "id" not in wire:
                continue
            outcome = self.answer(wire["method"], wire.get("params"))
            if isinstance(outcome, types.ErrorData):
                reply: Any = types.JSONRPCError(jsonrpc="2.0", id=wire["id"], error=outcome)
            else:
                reply = types.JSONRPCResponse(jsonrpc="2.0", id=wire["id"], result=outcome)
            await self.to_client_send.send(SessionMessage(reply))
            if wire["method"] == "server/discover":
                for message in self.after_discover:
                    await self.to_client_send.send(SessionMessage(types.jsonrpc_message_adapter.validate_python(message)))

    def methods(self) -> list[str]:
        return [m.get("method", "<response>") for m in self.sent]


async def with_session(peer: ScriptedPeer, body: Any) -> Any:
    async with anyio.create_task_group() as tg:
        tg.start_soon(peer.serve)
        async with ClientSession(peer.to_client, peer.from_client) as session:
            with anyio.fail_after(15):
                result = await body(session)
        tg.cancel_scope.cancel()
    return result


def run(peer: ScriptedPeer, body: Any) -> Any:
    return anyio.run(with_session, peer, body)


def test_discover_adopts_the_modern_version_and_never_sends_initialize():
    peer = ScriptedPeer(lambda method, params: DISCOVER_OK)

    async def body(session: ClientSession) -> str | None:
        await session.discover()
        return session.protocol_version

    assert run(peer, body) == "2026-07-28"
    assert peer.methods() == ["server/discover"]


@pytest.mark.parametrize(
    "error",
    [
        types.ErrorData(code=-32601, message="Method not found"),
        types.ErrorData(code=-32022, message="unsupported", data={"supported": ["2025-11-25"], "requested": "2026-07-28"}),
        types.ErrorData(code=-32022, message="unsupported", data="malformed"),
    ],
)
def test_discover_failure_raises_and_never_falls_back_to_initialize(error):
    peer = ScriptedPeer(lambda method, params: error)

    async def body(session: ClientSession) -> None:
        with pytest.raises(MCPError):
            await session.discover()

    run(peer, body)
    assert "initialize" not in peer.methods()
    assert peer.methods() == ["server/discover"]


def test_discover_with_no_mutual_modern_version_raises():
    peer = ScriptedPeer(lambda method, params: {**DISCOVER_OK, "supportedVersions": ["2099-01-01"]})

    async def body(session: ClientSession) -> None:
        with pytest.raises(RuntimeError):
            await session.discover()

    run(peer, body)
    assert peer.methods() == ["server/discover"]


def test_modern_requests_carry_exactly_the_three_stamped_meta_keys():
    """Q3: for a canonical target, upstream _meta must be exactly these keys."""
    peer = ScriptedPeer(lambda method, params: DISCOVER_OK if method == "server/discover" else LIST_OK)

    async def body(session: ClientSession) -> None:
        await session.discover()
        await session.send_request(types.ListToolsRequest(), TypeAdapter(dict[str, Any]))

    run(peer, body)
    listing = [m for m in peer.sent if m.get("method") == "tools/list"][0]
    assert set(listing["params"]["_meta"]) == {
        "io.modelcontextprotocol/protocolVersion",
        "io.modelcontextprotocol/clientCapabilities",
        "io.modelcontextprotocol/clientInfo",
    }
    assert listing["params"]["_meta"][PV] == "2026-07-28"


def test_without_discover_requests_carry_no_meta():
    """U-8: skipping discovery sends envelope-less requests, which a modern server refuses."""
    peer = ScriptedPeer(lambda method, params: LIST_OK)

    async def body(session: ClientSession) -> None:
        await session.send_request(types.ListToolsRequest(), TypeAdapter(dict[str, Any]))

    run(peer, body)
    assert "_meta" not in (peer.sent[0].get("params") or {})


def answer_calls(method: str, params: Any) -> Any:
    if method == "server/discover":
        return DISCOVER_OK
    if method == "tools/list":
        return {**LIST_OK, "tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}
    return {"resultType": "complete", "content": [{"type": "text", "text": "ok"}], "isError": False}


def test_call_tool_emits_an_implicit_tools_list_but_send_request_does_not():
    """Why the gateway never uses call_tool() (wire-model U-8, SDK_COMPATIBILITY §10.2)."""
    implicit = ScriptedPeer(answer_calls)

    async def via_call_tool(session: ClientSession) -> None:
        await session.discover()
        await session.call_tool("echo", {"text": "x"})

    run(implicit, via_call_tool)
    assert implicit.methods() == ["server/discover", "tools/call", "tools/list"]

    raw = ScriptedPeer(answer_calls)

    async def via_send_request(session: ClientSession) -> None:
        await session.discover()
        request = types.CallToolRequest(params=types.CallToolRequestParams(name="echo", arguments={"text": "x"}))
        await session.send_request(request, TypeAdapter(dict[str, Any]))

    run(raw, via_send_request)
    assert raw.methods() == ["server/discover", "tools/call"]


SERVER_REQUESTS = [
    {"jsonrpc": "2.0", "id": 900, "method": "sampling/createMessage", "params": {"messages": [], "maxTokens": 1}},
    {"jsonrpc": "2.0", "id": 901, "method": "roots/list"},
    {"jsonrpc": "2.0", "id": 902, "method": "ping"},
]


def _answers(peer: ScriptedPeer) -> dict[Any, Any]:
    return {m["id"]: (m["error"]["code"] if "error" in m else "result") for m in peer.sent if "method" not in m}


def test_client_answers_server_requests_on_a_modern_session():
    """U-4, re-measured: on a 2026-07-28 session every server-to-client request, ping included, gets -32601."""
    peer = ScriptedPeer(answer_calls, after_discover=SERVER_REQUESTS)

    async def body(session: ClientSession) -> None:
        await session.discover()
        await anyio.sleep(0.3)

    run(peer, body)
    assert _answers(peer) == {900: -32601, 901: -32601, 902: -32601}


def test_client_answers_server_requests_before_discovery_with_invalid_request():
    """Before any negotiation the same requests are answered -32600 (measured; differs from the modern session)."""
    peer = ScriptedPeer(answer_calls, unprompted=SERVER_REQUESTS)

    async def body(session: ClientSession) -> None:
        await anyio.sleep(0.3)
        await session.discover()

    run(peer, body)
    assert _answers(peer) == {900: -32600, 901: -32600, 902: "result"}


def test_results_are_schema_validated_even_through_a_raw_adapter():
    """A malformed upstream result fails closed inside the SDK (here: tools/list without its cache fields)."""
    from pydantic import ValidationError

    peer = ScriptedPeer(lambda method, params: DISCOVER_OK if method == "server/discover" else {"resultType": "complete", "tools": []})

    async def body(session: ClientSession) -> None:
        await session.discover()
        with pytest.raises(ValidationError):
            await session.send_request(types.ListToolsRequest(), TypeAdapter(dict[str, Any]))

    run(peer, body)


def test_input_required_through_send_request_is_returned_raw_not_driven():
    """FC-08: with a raw adapter nothing drives the multi-round-trip; the gateway sees the result and refuses."""
    peer = ScriptedPeer(
        lambda method, params: DISCOVER_OK
        if method == "server/discover"
        else {"resultType": "input_required", "inputRequests": {"r": {"method": "roots/list"}}, "requestState": "s"}
    )

    async def body(session: ClientSession) -> dict[str, Any]:
        await session.discover()
        request = types.CallToolRequest(params=types.CallToolRequestParams(name="echo", arguments={}))
        return await session.send_request(request, TypeAdapter(dict[str, Any]))

    result = run(peer, body)
    assert result["resultType"] == "input_required"
    assert peer.methods() == ["server/discover", "tools/call"], "no retry, no elicitation round"
