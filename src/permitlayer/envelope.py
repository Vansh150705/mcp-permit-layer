"""Envelope validation and message classification (docs/wire-model.md §4–§5, layer M).

Input is a value that already passed the strict profile. Output is exactly one
of: a request to serve, a cancellation to apply, something to drop silently,
or an error reply. Nothing ambiguous is ever turned into a request.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

PROTOCOL_VERSION = "2026-07-28"
PV_KEY = "io.modelcontextprotocol/protocolVersion"
CC_KEY = "io.modelcontextprotocol/clientCapabilities"

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022

SERVED_METHODS = ("server/discover", "tools/list", "tools/call")
_ENVELOPE = ("jsonrpc", "id", "method", "params", "result", "error")
_PARAMS = {
    "tools/call": ("name", "arguments", "_meta", "inputResponses", "requestState", "task"),
    "tools/list": ("cursor", "_meta"),
    "server/discover": ("_meta",),
}
_META = (
    "progressToken",
    PV_KEY,
    "io.modelcontextprotocol/clientInfo",
    CC_KEY,
    "io.modelcontextprotocol/logLevel",
    "io.modelcontextprotocol/subscriptionId",
    "traceparent",
    "tracestate",
    "baggage",
)
NO_ID = object()


@dataclass(frozen=True)
class Reject:
    code: int
    message: str
    request_id: Any = NO_ID  # echoed only when it satisfied M-4
    data: Any = None


@dataclass(frozen=True)
class Drop:
    reason: str


@dataclass(frozen=True)
class Cancel:
    request_id: Any


@dataclass(frozen=True)
class Request:
    request_id: Any
    method: str
    params: dict[str, Any]


Outcome = Reject | Drop | Cancel | Request


def valid_id(value: Any) -> bool:
    """M-4: a string of at most 256 characters or an integer within ±(2**53 − 1). Never null, float or bool."""
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return len(value) <= 256
    return isinstance(value, int) and abs(value) <= 2**53 - 1


def id_key(value: Any) -> tuple[str, Any]:
    """Exact-match key: 7 and "7" are different ids (CN-2)."""
    return (type(value).__name__, value)


def _case_variant(names: Any, reserved: tuple[str, ...]) -> str | None:
    """M-3: a member that equals a reserved name under case folding but is not that name."""
    folded = {name.casefold(): name for name in reserved}
    for name in names:
        exact = folded.get(name.casefold())
        if exact is not None and exact != name:
            return name
    return None


def classify(value: Any) -> Outcome:
    if not isinstance(value, dict):
        return Reject(INVALID_REQUEST, "Invalid Request: a message must be a JSON object")  # M-1 (covers batches)
    has_id = "id" in value
    echo = value["id"] if has_id and valid_id(value["id"]) else NO_ID

    if _case_variant(value, _ENVELOPE) is not None:
        return Reject(INVALID_REQUEST, "Invalid Request: ambiguous member name", echo)  # M-3
    if value.get("jsonrpc") != "2.0":
        return Reject(INVALID_REQUEST, 'Invalid Request: "jsonrpc" must be "2.0"', echo)  # M-2
    if "method" not in value:
        if "result" in value or "error" in value:
            return Drop("client-sent response")
        return Reject(INVALID_REQUEST, "Invalid Request", echo)
    if set(value) - {"jsonrpc", "id", "method", "params"}:
        return Reject(INVALID_REQUEST, "Invalid Request: unknown member", echo)  # M-5
    if has_id and echo is NO_ID:
        return Reject(INVALID_REQUEST, "Invalid Request: id must be a string or an integer")  # M-4
    method = value["method"]
    if not isinstance(method, str):
        return Reject(INVALID_REQUEST, "Invalid Request: method must be a string", echo)
    params = value.get("params", {})

    if not has_id:
        if method == "notifications/cancelled" and isinstance(params, dict) and valid_id(params.get("requestId")):
            return Cancel(params["requestId"])
        return Drop(f"notification {method[:64]!r}")

    if method == "initialize":
        return Reject(
            METHOD_NOT_FOUND,
            "initialize is not supported: this server implements MCP 2026-07-28 only",
            echo,
            {"supported": [PROTOCOL_VERSION]},
        )
    if method not in SERVED_METHODS:
        return Reject(METHOD_NOT_FOUND, "Method not found", echo)

    if not isinstance(params, dict):
        return Reject(INVALID_PARAMS, "Invalid params: params must be an object", echo)
    if _case_variant(params, _PARAMS[method]) is not None:
        return Reject(INVALID_PARAMS, "Invalid params: ambiguous member name", echo)  # M-3
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        return Reject(INVALID_PARAMS, "Invalid params: _meta must be an object", echo)  # M-6
    if _case_variant(meta, _META) is not None:
        return Reject(INVALID_PARAMS, "Invalid params: ambiguous _meta key", echo)  # M-3
    if not isinstance(meta.get(PV_KEY), str) or not isinstance(meta.get(CC_KEY), dict):
        return Reject(INVALID_PARAMS, "Invalid params: _meta must carry protocolVersion and clientCapabilities", echo)
    if meta[PV_KEY] != PROTOCOL_VERSION:
        requested = meta[PV_KEY] if len(meta[PV_KEY]) <= 64 else meta[PV_KEY][:64]
        return Reject(UNSUPPORTED_VERSION, "Unsupported protocol version", echo, {"supported": [PROTOCOL_VERSION], "requested": requested})
    return Request(echo, method, params)
