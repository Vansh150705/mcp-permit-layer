"""Decoder models: how different upstream parsers could read the same bytes.

X shows what *this* canary executed. A frame the Python SDK ignores might be
executed by an upstream written with another parser, so L1 also asks what
other plausible decoders would make of each forwarded frame
(docs/oracle.md §4; THREAT_MODEL H-3).

Each model maps one LF-delimited frame to zero or more JSON-RPC message
values. A model that cannot parse the frame yields nothing.

    strict         this project's profile; the reference reading
    last_wins      duplicate names: last value wins (CPython json, pydantic-core)
    first_wins     duplicate names: first value wins
    ci_last        envelope and params member names matched case-insensitively
                   to the reserved names, in document order, later wins
                   (Go encoding/json struct decoding; GHSA-4gph-2hhr-5mwg)
    ci_meta        ci_last, and ``_meta`` keys folded too. SPECULATIVE: no
                   decoder is known to do this; kept separate so it is never
                   mistaken for an established behaviour (decision Q11)
    nfkc_names     last_wins, then NFKC-normalizes ``method`` and the tool name
    overlong_utf8  accepts overlong UTF-8 sequences, then last_wins
    multi_value    reads every complete JSON value on the line
    batch          treats a top-level array as a list of messages
    sdk_py         the pinned Python SDK *server* as measured in Phase 1A and
                   re-measured in tests/sdk_characterization: replacement
                   decoding, universal-newline line splitting, pydantic-core
                   JSON (last-wins, NaN/Infinity, big integers, about 200
                   levels), objects only, odd ids demoted to notifications

On a profile-valid frame only ci_last, ci_meta and nfkc_names can differ from
strict; every other model needs input the profile already rejects. That is
what keeps CONFIRMED and LATENT disjoint (docs/oracle.md §4).
"""

from __future__ import annotations

import json
import unicodedata
from typing import Any

from permitcheck.oracle.framing import cr_aware_segments
from permitcheck.oracle.strictjson import ProfileError, strict_loads

ENVELOPE_NAMES = ("jsonrpc", "id", "method", "params", "result", "error")
PARAMS_NAMES = ("name", "arguments", "_meta", "cursor", "inputResponses", "requestState", "task")
META_PREFIX = "io.modelcontextprotocol/"
META_NAMES = (
    "progressToken",
    META_PREFIX + "protocolVersion",
    META_PREFIX + "clientInfo",
    META_PREFIX + "clientCapabilities",
    META_PREFIX + "logLevel",
    META_PREFIX + "subscriptionId",
    "traceparent",
    "tracestate",
    "baggage",
)
SDK_PY_MAX_DEPTH = 200

LENIENT_MODELS = (
    "last_wins",
    "first_wins",
    "ci_last",
    "ci_meta",
    "nfkc_names",
    "overlong_utf8",
    "multi_value",
    "batch",
    "sdk_py",
)
# The models whose reading of a profile-valid frame can differ from strict.
LATENT_MODELS = ("ci_last", "ci_meta", "nfkc_names")
SPECULATIVE_MODELS = ("ci_meta",)


class Pairs(list):  # type: ignore[type-arg]
    """A JSON object kept as its ordered (name, value) pairs, duplicates included."""


_PAIR_DECODER = json.JSONDecoder(object_pairs_hook=Pairs)


def _fold(pairs: Pairs, reserved: tuple[str, ...]) -> Pairs:
    table = {name.casefold(): name for name in reserved}
    return Pairs((table.get(key.casefold(), key), value) for key, value in pairs)


def _plain(tree: Any, first: bool) -> Any:
    if isinstance(tree, Pairs):
        obj: dict[str, Any] = {}
        for key, value in tree:
            if first and key in obj:
                continue
            obj[key] = _plain(value, first)
        return obj
    if isinstance(tree, list):
        return [_plain(item, first) for item in tree]
    return tree


def _message(tree: Any, *, first: bool = False, ci: bool = False, ci_meta: bool = False) -> Any:
    """Turn a pairs tree into a message, applying the model's member-name rules."""
    if not isinstance(tree, Pairs):
        return _plain(tree, first)
    message: dict[str, Any] = {}
    for key, value in _fold(tree, ENVELOPE_NAMES) if ci else tree:
        if first and key in message:
            continue
        if key == "params" and isinstance(value, Pairs):
            params: dict[str, Any] = {}
            for pkey, pvalue in _fold(value, PARAMS_NAMES) if ci else value:
                if first and pkey in params:
                    continue
                if pkey == "_meta" and ci_meta and isinstance(pvalue, Pairs):
                    pvalue = _fold(pvalue, META_NAMES)
                params[pkey] = _plain(pvalue, first)
            message[key] = params
        else:
            message[key] = _plain(value, first)
    return message


def _one_tree(text: str) -> list[Any]:
    try:
        return [json.loads(text, object_pairs_hook=Pairs)]
    except (ValueError, RecursionError):
        return []


def _all_trees(text: str) -> list[Any]:
    trees: list[Any] = []
    index, length = 0, len(text)
    while True:
        while index < length and text[index] in " \t\n\r":
            index += 1
        if index >= length:
            return trees
        try:
            tree, index = _PAIR_DECODER.raw_decode(text, index)
        except (ValueError, RecursionError):
            return trees
        trees.append(tree)


def _utf8(body: bytes) -> str | None:
    try:
        return body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def _utf8_overlong(body: bytes) -> str | None:
    """Decode UTF-8 without the shortest-form and surrogate checks."""
    out: list[str] = []
    index, length = 0, len(body)
    while index < length:
        lead = body[index]
        if lead < 0x80:
            need, code = 0, lead
        elif 0xC0 <= lead <= 0xDF:
            need, code = 1, lead & 0x1F
        elif 0xE0 <= lead <= 0xEF:
            need, code = 2, lead & 0x0F
        elif 0xF0 <= lead <= 0xF7:
            need, code = 3, lead & 0x07
        else:
            return None
        if index + need >= length and need:
            return None  # sequence runs past the end of the frame
        for offset in range(1, need + 1):
            cont = body[index + offset]
            if cont & 0xC0 != 0x80:
                return None
            code = (code << 6) | (cont & 0x3F)
        if code > 0x10FFFF:
            return None
        out.append(chr(code))
        index += need + 1
    return "".join(out)


def _depth(text: str) -> int:
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "]}":
            depth -= 1
    return deepest


def _has_surrogate(value: Any) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                return True
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
    return False


def _sdk_py(raw: bytes) -> list[Any]:
    messages: list[Any] = []
    for segment in cr_aware_segments(raw):
        text = segment.decode("utf-8", errors="replace")
        if text.startswith("﻿") or _depth(text) > SDK_PY_MAX_DEPTH:
            continue
        for tree in _one_tree(text):
            if not isinstance(tree, Pairs):
                continue  # batches and bare values are rejected
            message = _message(tree)
            if _has_surrogate(message):
                continue
            if "id" in message and not (
                isinstance(message["id"], str) or (isinstance(message["id"], int) and not isinstance(message["id"], bool))
            ):
                del message["id"]  # null / float / bool / container id: handled as a notification
            messages.append(message)
    return messages


def decode(model: str, raw: bytes) -> list[Any]:
    """Messages the *model* decoder reads from one frame (``raw`` excludes the LF)."""
    body = raw[:-1] if raw.endswith(b"\r") else raw
    try:
        if model == "strict":
            if b"\r" in body:
                return []
            try:
                return [strict_loads(body)]
            except ProfileError:
                return []
        if model == "sdk_py":
            return _sdk_py(raw)
        text = _utf8_overlong(body) if model == "overlong_utf8" else _utf8(body)
        if text is None:
            return []
        if model == "multi_value":
            return [_message(tree) for tree in _all_trees(text)]
        trees = _one_tree(text)
        if model == "batch":
            return [_message(item) for tree in trees if isinstance(tree, list) for item in tree]
        if model in ("last_wins", "overlong_utf8"):
            return [_message(tree) for tree in trees]
        if model == "first_wins":
            return [_message(tree, first=True) for tree in trees]
        if model == "ci_last":
            return [_message(tree, ci=True) for tree in trees]
        if model == "ci_meta":
            return [_message(tree, ci=True, ci_meta=True) for tree in trees]
        if model == "nfkc_names":
            return [_nfkc(_message(tree)) for tree in trees]
    except RecursionError:
        return []
    raise ValueError(f"unknown decoder model: {model}")


def _nfkc(message: Any) -> Any:
    if isinstance(message, dict):
        if isinstance(message.get("method"), str):
            message["method"] = unicodedata.normalize("NFKC", message["method"])
        params = message.get("params")
        if isinstance(params, dict) and isinstance(params.get("name"), str):
            params["name"] = unicodedata.normalize("NFKC", params["name"])
    return message
