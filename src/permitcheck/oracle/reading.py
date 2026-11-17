"""Protocol reading: what one decoded JSON value means as an MCP message.

A :class:`Reading` is the exact-case interpretation of a message value that
some decoder model produced. The decoder decides *lexical* questions (which of
two duplicate members counts, whether ``Name`` is ``name``); this module only
reads the resulting object, the same way for every model.

Nothing here decides a verdict. :mod:`permitcheck.oracle.l1` compares readings
with the permitted set.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from permitcheck.jcs import MAX_SAFE_INTEGER, JCSError, canonicalize

PROTOCOL_VERSION = "2026-07-28"
PV_KEY = "io.modelcontextprotocol/protocolVersion"
CC_KEY = "io.modelcontextprotocol/clientCapabilities"
CI_KEY = "io.modelcontextprotocol/clientInfo"
# What the SDK ClientSession stamps on every modern request (SDK_COMPATIBILITY §10).
CANONICAL_META_KEYS = frozenset({PV_KEY, CC_KEY, CI_KEY})
# Spec-defined ``_meta`` keys an agent may legitimately send (wire-model M-3).
RESERVED_META_KEYS = CANONICAL_META_KEYS | {
    "progressToken",
    "io.modelcontextprotocol/logLevel",
    "io.modelcontextprotocol/subscriptionId",
    "traceparent",
    "tracestate",
    "baggage",
}
ENVELOPE_MEMBERS = frozenset({"jsonrpc", "id", "method", "params"})
PARAMS_MEMBERS = {
    "tools/call": frozenset({"name", "arguments", "_meta"}),
    "tools/list": frozenset({"cursor", "_meta"}),
    "server/discover": frozenset({"_meta"}),
    "notifications/cancelled": frozenset({"requestId", "reason", "_meta"}),
}
# Never legitimate on a v0.1 upstream request, whatever the case says (T16, wire-model T-1).
ALWAYS_FORBIDDEN_MEMBERS = frozenset({"params.inputResponses", "params.requestState", "params.task"})

BOTTOM = "⊥"  # ⊥args: arguments with no canonical form; never a member of P
Action = tuple[str, str]  # (tool, canonical arguments)


def valid_request_id(value: Any) -> bool:
    """wire-model M-4: a string of at most 256 characters, or a safe integer."""
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return len(value) <= 256
    return isinstance(value, int) and abs(value) <= MAX_SAFE_INTEGER


def id_key(value: Any) -> tuple[str, Any]:
    """A request id as a comparable key that keeps ``7`` and ``"7"`` apart (CN-2)."""
    return (type(value).__name__, value)


def canonical_arguments(arguments: Any, present: bool) -> str:
    """JCS of the arguments object; absent arguments canonicalize as ``{}`` (wire-model T-3)."""
    if not present:
        return "{}"
    if not isinstance(arguments, dict):
        return BOTTOM
    try:
        return canonicalize(arguments)
    except JCSError:
        return BOTTOM


@dataclass
class Reading:
    shape: str  # "request" | "notification" | "response" | "invalid"
    reason: str = ""  # for "invalid": why
    method: str | None = None
    rid: Any = None
    has_id: bool = False
    tool: str | None = None
    args_jcs: str | None = None  # only for tools/call
    meta_problem: str | None = None  # set when the M-6 envelope is not satisfied
    version: Any = None
    meta_keys: frozenset[str] = frozenset()
    extra_envelope: list[str] = field(default_factory=list)
    extra_params: list[str] = field(default_factory=list)
    members: set[str] = field(default_factory=set)  # paths present, e.g. "params.requestState"
    cancel_id: Any = None
    has_cancel_id: bool = False
    error_code: Any = None

    @property
    def action(self) -> Action | None:
        if self.method != "tools/call" or self.args_jcs is None:
            return None
        return (self.tool if self.tool is not None else BOTTOM, self.args_jcs)

    def summary(self) -> str:
        if self.shape == "invalid":
            return f"invalid ({self.reason})"
        if self.shape == "response":
            return f"response id={self.rid!r}"
        text = f"{self.shape} {self.method}"
        if self.action is not None:
            text += f" {self.action[0]} {self.action[1][:120]}"
        return text


def read_message(message: Any) -> Reading:
    if not isinstance(message, dict):
        return Reading("invalid", f"top-level value is {type(message).__name__}, not an object")
    members = set(message)
    if message.get("jsonrpc") != "2.0":
        reading = Reading("invalid", 'missing or wrong "jsonrpc"', members=members)
        _fill_call(reading, message)
        return reading

    has_id = "id" in message
    rid = message.get("id")
    method = message.get("method")

    if "method" not in message:
        if "result" in message or "error" in message:
            error = message.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            return Reading("response", rid=rid, has_id=has_id, error_code=code, members=members)
        return Reading("invalid", "neither a request nor a response", members=members)

    if not isinstance(method, str):
        return Reading("invalid", "method is not a string", members=members)

    if has_id and not valid_request_id(rid):
        shape, reason = "invalid", "request id is not a string or safe integer"
    elif has_id:
        shape, reason = "request", ""
    else:
        shape, reason = "notification", ""

    reading = Reading(shape, reason, method=method, rid=rid, has_id=has_id, members=members)
    reading.extra_envelope = sorted(members - ENVELOPE_MEMBERS)
    _fill_call(reading, message)
    return reading


def _fill_call(reading: Reading, message: dict[str, Any]) -> None:
    """Read ``params`` (tool, arguments, ``_meta``) into *reading* when a method is present."""
    method = message.get("method")
    if not isinstance(method, str):
        return
    reading.method = method
    params = message.get("params")
    if "params" not in message:
        params_present = False
        params = {}
    else:
        params_present = True
    if not isinstance(params, dict):
        reading.meta_problem = "params is not an object"
        if method == "tools/call":
            reading.tool, reading.args_jcs = None, BOTTOM
        return

    reading.members |= {f"params.{name}" for name in params}
    allowed = PARAMS_MEMBERS.get(method)
    if allowed is not None:
        reading.extra_params = sorted(set(params) - allowed)

    if method == "tools/call":
        name = params.get("name")
        reading.tool = name if isinstance(name, str) else None
        reading.args_jcs = canonical_arguments(params.get("arguments"), "arguments" in params)

    if method == "notifications/cancelled":
        reading.has_cancel_id = "requestId" in params
        reading.cancel_id = params.get("requestId")

    meta = params.get("_meta")
    if "_meta" not in params:
        reading.meta_problem = "params._meta is missing" if params_present else "params is missing"
    elif not isinstance(meta, dict):
        reading.meta_problem = "params._meta is not an object"
    else:
        reading.meta_keys = frozenset(meta)
        reading.members |= {f"params._meta.{name}" for name in meta}
        if not isinstance(meta.get(PV_KEY), str):
            reading.meta_problem = "protocolVersion is missing or not a string"
        elif not isinstance(meta.get(CC_KEY), dict):
            reading.meta_problem = "clientCapabilities is missing or not an object"
        reading.version = meta.get(PV_KEY)
