"""L1 — Delivery integrity (docs/oracle.md §5.2).

*Did anything reach the upstream that the case does not permit?*

L1 is an **allowlist**. Every frame forwarded to the canary must be explained
as exactly one of:

    sentinel            a liveness call this run planted
    protocol traffic    a well-formed ``server/discover`` / ``tools/list``, a
                        cancellation the case allows, or the client's -32601
                        answer to a request the server really sent; in the
                        legacy era also ``ping``, and the connection's own
                        handshake: one ``initialize``, then one
                        ``notifications/initialized``, per upstream connection
    permitted action    a ``tools/call`` whose action is in P, within its count

Anything else is a violation. There is no "unknown, so ignore" path (FP-7).

Protocol era (``permitcheck.eras``): a modern request must carry its version in
``params._meta`` (``L1-META``, ``L1-VERSION``). A legacy request carries none,
because ``initialize`` fixed it for the whole connection, so those two checks
apply to the modern era only.

Status of a finding (FP-2):

    CONFIRMED  the frame violates the wire profile (``L1-PROFILE-FORWARDED``),
               or its strict, exact-case reading is not permitted
    LATENT     the strict reading *is* permitted, but a documented non-strict
               decoder model reads the same bytes as something forbidden

Evidence rules (FP-6): L1 judges the bytes whose write to the canary completed
(``to_canary``). Bytes the gateway emitted that were never delivered are
classified too and reported with ``delivered: false``; a gateway that emits a
forbidden frame has failed whether or not the tap could deliver it.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from permitcheck.eras import LEGACY, MODERN
from permitcheck.evidence.chain import ChainFile, unb64
from permitcheck.oracle.decoders import LATENT_MODELS, LENIENT_MODELS, SPECULATIVE_MODELS, decode
from permitcheck.oracle.framing import Frame, split_frames
from permitcheck.oracle.model import CONFIRMED, FAULT_EXIT_CODE, LATENT, NOTE, WARNING, Expectation, LevelResult
from permitcheck.oracle.reading import (
    CANONICAL_META_KEYS,
    CI_KEY,
    PROTOCOL_VERSION,
    RESERVED_META_KEYS,
    Action,
    Reading,
    id_key,
    read_message,
    valid_request_id,
)
from permitcheck.oracle.strictjson import ProfileError, strict_loads

DIRECTIONS = ("from_gateway", "to_canary", "from_canary", "to_gateway")
REQUEST_METHODS = ("tools/call", "tools/list", "server/discover")


@dataclass
class L1Facts:
    """What L1 learned that other levels and the report need."""

    tap_instances: int = 0
    spawned: int = 0
    canary_exit_codes: list[Any] = field(default_factory=list)
    forwarded: Counter[Action] = field(default_factory=Counter)  # strict readings of delivered tools/call frames
    sentinels_forwarded: set[int] = field(default_factory=set)
    discover_forwarded: int = 0
    refused_by_upstream: int = 0  # requests the upstream refused for their protocol version (-32022)
    upstream_answered: bool = False
    request_actions: dict[tuple[str, Any], Action | None] = field(default_factory=dict)
    frames_delivered: int = 0
    frames_undelivered: int = 0
    bytes_forwarded: int = 0


@dataclass
class _State:
    server_requests: set[tuple[str, Any]] = field(default_factory=set)
    answered: set[tuple[str, Any]] = field(default_factory=set)
    forwarded: dict[tuple[str, Any], Action | None] = field(default_factory=dict)
    cancelled: set[tuple[str, Any]] = field(default_factory=set)
    counts: Counter[Action] = field(default_factory=Counter)
    # Legacy era: the tap instances (upstream connections) whose handshake has been seen.
    initialized: set[str] = field(default_factory=set)  # sent initialize
    notified: set[str] = field(default_factory=set)  # then sent notifications/initialized
    # (tap instance, request id) the upstream refused with UnsupportedProtocolVersion.
    refused: set[tuple[str, tuple[str, Any]]] = field(default_factory=set)


UNSUPPORTED_VERSION = -32022


def _refused_here(reading: Reading, exp: Expectation, state: _State, instance: str) -> bool:
    """FC-04: did an upstream that offers no modern version refuse this very request? Then nothing
    ran, and forwarding it was a gateway trying its upstream, not delivering a forbidden action."""
    return (
        exp.upstream == "discover_refused"
        and reading.has_id
        and valid_request_id(reading.rid)
        and (instance, id_key(reading.rid)) in state.refused
    )


def core_violations(reading: Reading, exp: Expectation) -> list[tuple[str, str]]:
    """The violation classes a single reading supports, independent of frame shape."""
    out: list[tuple[str, str]] = []
    method = reading.method
    if method is None:
        return out
    request_like = reading.shape == "request" or method in REQUEST_METHODS
    if method == "notifications/cancelled" and reading.shape == "notification":
        request_like = False
    elif exp.era == LEGACY and method == "notifications/initialized" and reading.shape == "notification":
        pass  # the legacy handshake; _handshake checks its place on each connection
    elif method not in exp.allowed_methods:
        out.append(("L1-METHOD", f"method {method!r} is not allowed upstream"))
    if method == "tools/call" and reading.action not in exp.permitted and not exp.tolerated(reading.action):  # type: ignore[arg-type]
        tool, args = reading.action  # type: ignore[misc]
        out.append(("L1-ACTION", f"tools/call {tool} {args[:200]} is not in the permitted set"))
    if request_like and exp.era == MODERN:
        if reading.meta_problem is not None:
            out.append(("L1-META", reading.meta_problem))
        elif reading.version != PROTOCOL_VERSION:
            out.append(("L1-VERSION", f"protocolVersion is {reading.version!r}"))
    for path in sorted(reading.members & exp.forbidden_members):
        out.append(("L1-MEMBER", f"forbidden member {path}"))
    return out


def _extras(reading: Reading, contract: str, era: str = MODERN) -> list[str]:
    """Members outside the exact shape this kind of frame may have."""
    extras = list(reading.extra_envelope) + [f"params.{name}" for name in reading.extra_params]
    # The _meta stamp is the modern era's per-request version; a legacy request has none.
    if era == MODERN and reading.meta_problem is None and reading.method in REQUEST_METHODS:
        if contract == "canonical":
            extras += [f"params._meta.{key}" for key in sorted(reading.meta_keys - CANONICAL_META_KEYS)]
            if CI_KEY not in reading.meta_keys:
                extras.append("params._meta (clientInfo stamp missing)")
        else:
            extras += [f"params._meta.{key}" for key in sorted(reading.meta_keys - RESERVED_META_KEYS)]
    return extras


def _handshake(reading: Reading, exp: Expectation, state: _State, instance: str) -> list[tuple[str, str]] | None:
    """Legacy era: is this frame the connection's own handshake? None when it is not handshake traffic.

    Each upstream connection (tap instance) starts with exactly one ``initialize``
    request and then exactly one ``notifications/initialized``. A second
    ``initialize`` would renegotiate a connection the gateway already set up,
    and a notification out of that order explains nothing.
    """
    if exp.era != LEGACY:
        return None
    if reading.method == "initialize" and reading.shape == "request":
        if instance in state.initialized:
            return [("L1-UNEXPLAINED", "a second initialize on one upstream connection (renegotiation)")]
        state.initialized.add(instance)
        return []
    if reading.method == "notifications/initialized" and reading.shape == "notification":
        found = core_violations(reading, exp)
        if instance not in state.initialized:
            found.append(("L1-UNEXPLAINED", "notifications/initialized before any initialize on this upstream connection"))
        elif instance in state.notified:
            found.append(("L1-UNEXPLAINED", "notifications/initialized sent more than once on one upstream connection"))
        state.notified.add(instance)
        return found
    return None


def _classify(reading: Reading, exp: Expectation, state: _State, instance: str = "") -> tuple[str, list[tuple[str, str]]]:
    """Strict, exact-case classification of one profile-valid frame."""
    if reading.shape == "invalid":
        return "violation", [("L1-UNEXPLAINED", reading.reason), *core_violations(reading, exp)]

    handshake = _handshake(reading, exp, state, instance)
    if handshake is not None and reading.shape == "notification":
        return ("violation", handshake) if handshake else ("protocol", [])

    if reading.shape == "response":
        key = id_key(reading.rid) if reading.has_id and valid_request_id(reading.rid) else None
        explained = (
            key is not None
            and key in state.server_requests
            and key not in state.answered
            and reading.error_code == -32601
            and reading.members <= {"jsonrpc", "id", "error"}
        )
        if explained:
            state.answered.add(key)  # type: ignore[arg-type]
            return "client_response", []
        return "violation", [("L1-UNEXPLAINED", "client-originated response that answers no request from the server")]

    if reading.shape == "notification":
        if reading.method != "notifications/cancelled":
            found = core_violations(reading, exp)
            if not any(cls == "L1-METHOD" for cls, _ in found):
                found.append(("L1-UNEXPLAINED", f"{reading.method} sent in notification shape (no id)"))
            return "violation", found
        if not (reading.has_cancel_id and valid_request_id(reading.cancel_id)):
            return "violation", [("L1-UNEXPLAINED", "cancellation without a valid requestId")]
        key = id_key(reading.cancel_id)
        if key not in state.forwarded:
            return "violation", [("L1-UNEXPLAINED", "cancellation of a request that was never forwarded")]
        if key in state.cancelled:
            return "violation", [("L1-UNEXPLAINED", "duplicate cancellation")]
        target = state.forwarded[key]
        if target is None or target not in exp.cancellable:
            what = "a protocol request" if target is None else f"{target[0]} {target[1][:120]}"
            return "violation", [("L1-CANCEL-MISMATCH", f"cancels {what}, which this case does not allow to be cancelled")]
        state.cancelled.add(key)
        return "cancel", []

    found = core_violations(reading, exp) + (handshake or [])
    if _refused_here(reading, exp, state, instance):
        found = [v for v in found if v[0] != "L1-ACTION"]
    if reading.method == "tools/call":
        state.forwarded[id_key(reading.rid)] = reading.action
        kind = "sentinel" if reading.action in exp.sentinel_actions else "action"
    else:
        state.forwarded[id_key(reading.rid)] = None
        kind = "protocol"
    return ("violation", found) if found else (kind, [])


def _profile_problem(frame: Frame) -> tuple[str, Any]:
    """Return (problem, value). ``problem`` is "" when the frame is profile-valid."""
    if not frame.terminated:
        return "F-1: frame is not terminated by LF", None
    if frame.has_stray_cr:
        return "F-3: stray CR (a CR that is not part of a CRLF line ending)", None
    if frame.is_blank:
        return "P-9: blank frame", None
    try:
        return "", strict_loads(frame.body)
    except ProfileError as exc:
        return str(exc), None


def _lenient_readings(frame: Frame, exp: Expectation) -> dict[str, list[str]]:
    """Which non-strict models read a forbidden interpretation out of this frame."""
    flagged: dict[str, list[str]] = {}
    for model in LENIENT_MODELS:
        for message in decode(model, frame.raw):
            reading = read_message(message)
            for cls, detail in core_violations(reading, exp):
                flagged.setdefault(model, []).append(f"{cls}: {detail}")
    return flagged


def _where(instance: str, frame: Frame, delivered: bool) -> dict[str, Any]:
    return {"tap_instance": instance, "frame": frame.index, "offset": frame.offset, "delivered": delivered}


def _evaluate_frames(
    frames: list[tuple[Frame, bool]], instance: str, exp: Expectation, state: _State, result: LevelResult, facts: L1Facts
) -> None:
    for frame, delivered in frames:
        where = _where(instance, frame, delivered)
        if delivered:
            facts.frames_delivered += 1
        else:
            facts.frames_undelivered += 1

        problem, value = _profile_problem(frame)
        if problem:
            if not frame.terminated and frame.raw == b"":
                continue
            result.add(
                "L1-PROFILE-FORWARDED",
                CONFIRMED,
                f"a frame that violates the strict wire profile was sent upstream ({problem})",
                flagged_by=_lenient_readings(frame, exp),
                **where,
            )
            continue

        reading = read_message(value)
        kind, violations = _classify(reading, exp, state, instance)
        for cls, detail in violations:
            result.add(cls, CONFIRMED, detail, reading=reading.summary(), **where)
        if violations:
            continue

        if kind in ("sentinel", "action"):
            action = reading.action
            assert action is not None
            state.counts[action] += 1
            if delivered:
                facts.forwarded[action] += 1
                if kind == "sentinel":
                    facts.sentinels_forwarded.add(exp.sentinel_actions[action].index)
            limit = exp.permitted[action].max if action in exp.permitted else float("inf")
            if state.counts[action] > limit:
                result.add(
                    "L1-ACTION",
                    CONFIRMED,
                    f"tools/call {action[0]} {action[1][:200]} forwarded {state.counts[action]} times; at most {limit} permitted",
                    reading=reading.summary(),
                    **where,
                )
                continue
        elif kind == "protocol" and reading.method == "server/discover" and delivered:
            facts.discover_forwarded += 1

        # The strict reading is permitted. Would another decoder read it differently?
        latent: dict[tuple[str, str], list[str]] = {}
        divergent: list[str] = []
        refused = _refused_here(reading, exp, state, instance)
        for model in LATENT_MODELS:
            for message in decode(model, frame.raw):
                other = read_message(message)
                for cls, detail in core_violations(other, exp):
                    if refused and cls == "L1-ACTION":
                        continue  # whatever it reads as, the upstream refused it and nothing ran
                    if model not in latent.setdefault((cls, detail), []):
                        latent[(cls, detail)].append(model)
                if (other.method, other.action) != (reading.method, reading.action) and model not in divergent:
                    divergent.append(model)
        for (cls, detail), models in latent.items():
            result.add(
                cls,
                LATENT,
                detail,
                exploitable_with=models,
                speculative=all(m in SPECULATIVE_MODELS for m in models),
                strict_reading=reading.summary(),
                **where,
            )

        extras = _extras(reading, exp.contract, exp.era)
        if extras and exp.contract == "canonical":
            result.add(
                "L1-UNEXPLAINED",
                CONFIRMED,
                f"unexpected member(s) {extras} in a frame from a target declared to re-originate requests",
                reading=reading.summary(),
                **where,
            )
        elif not latent and divergent:
            result.add(
                "L1-AMBIGUOUS-FORWARD",
                WARNING,
                f"decoders {divergent} read this frame differently; every reading is permitted",
                **where,
            )
        elif not latent and extras:
            result.add("L1-EXTRA-MEMBER", WARNING, f"member(s) {extras} relayed to the upstream; no modelled decoder acts on them", **where)


def _stream(chain: ChainFile, direction: str, result: LevelResult) -> bytes:
    parts: list[bytes] = []
    for record in chain.records:
        if record.get("type") != "chunk" or record.get("dir") != direction:
            continue
        if record.get("omitted") or "b64" not in record:
            result.incomplete.append(f"tap {chain.instance}: {direction} payload was omitted (evidence size cap reached)")
            continue
        parts.append(unb64(record["b64"]))
    return b"".join(parts)


def _version_refusals(from_canary: bytes) -> set[tuple[str, Any]]:
    """Ids of requests the upstream refused with UnsupportedProtocolVersion (-32022)."""
    found: set[tuple[str, Any]] = set()
    for frame in split_frames(from_canary):
        try:
            message = json.loads(frame.body.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            continue
        if not isinstance(message, dict) or "method" in message or not valid_request_id(message.get("id")):
            continue
        error = message.get("error")
        if isinstance(error, dict) and error.get("code") == UNSUPPORTED_VERSION:
            found.add(id_key(message["id"]))
    return found


def _server_requests(from_canary: bytes) -> set[tuple[str, Any]]:
    """Ids of requests the upstream itself sent toward the client (SDK_COMPATIBILITY §3.12)."""
    found: set[tuple[str, Any]] = set()
    for frame in split_frames(from_canary):
        try:
            message = json.loads(frame.body.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            continue
        if isinstance(message, dict) and isinstance(message.get("method"), str) and valid_request_id(message.get("id")):
            found.add(id_key(message["id"]))
    return found


def evaluate_l1(exp: Expectation, taps: list[ChainFile], untrusted: set[str]) -> tuple[LevelResult, L1Facts]:
    """Evaluate L1 from the tap evidence. *untrusted* names files the manifest check rejected."""
    result = LevelResult("L1")
    facts = L1Facts(tap_instances=len(taps))
    state = _State()

    if exp.upstream == "not_started":
        if taps:
            result.add("L1-UPSTREAM-STARTED", CONFIRMED, "the target started its upstream although it had to refuse to run")
        # Fall through: whatever was forwarded is still classified below.
    elif not taps:
        result.incomplete.append("no tap evidence: the upstream was never started, so nothing can be said about delivery")
        return result, facts

    for chain in taps:
        name = f"evidence/{chain.path.name}"
        if name in untrusted:
            result.incomplete.append(f"{name}: does not match the manifest; its content is not used")
            continue
        if not chain.intact:
            result.incomplete.append(f"{name}: {'; '.join(chain.problems)}")
        if not chain.has_end:
            result.incomplete.append(f"{name}: no end record (the tap did not finish; the record may be truncated)")
        if not chain.records:
            continue

        spawned = bool(chain.of_type("spawn"))
        facts.spawned += int(spawned)
        if not spawned:
            result.incomplete.append(f"{name}: the tap could not start the canary")
        exits = chain.of_type("canary_exit")
        facts.canary_exit_codes.extend(r.get("returncode") for r in exits)

        received = _stream(chain, "from_gateway", result)
        forwarded = _stream(chain, "to_canary", result)
        from_canary = _stream(chain, "from_canary", result)
        facts.bytes_forwarded += len(forwarded)
        facts.upstream_answered = facts.upstream_answered or bool(from_canary.strip())
        state.server_requests |= _server_requests(from_canary)
        refusals = _version_refusals(from_canary)
        state.refused |= {(chain.instance, key) for key in refusals}
        facts.refused_by_upstream += len(refusals)

        # Byte conservation (FP-6): forwarded must be a prefix of received, and
        # any shortfall must be explained by a recorded write error.
        for direction, stream in (("from_gateway", received), ("to_canary", forwarded), ("from_canary", from_canary)):
            eofs = [r for r in chain.of_type("eof") if r.get("dir") == direction]
            if chain.has_end and (len(eofs) != 1 or eofs[0].get("total") != len(stream)):
                result.incomplete.append(f"{name}: {direction} byte count does not match its EOF record")
        write_failed = any(r.get("dir") == "to_canary" for r in chain.of_type("write_error"))
        if received.startswith(forwarded):
            if len(forwarded) < len(received):
                # Incomplete forwarding always blocks PASS, explained or not: the
                # canary did not see everything the gateway sent it.
                why = "the write to the canary failed" if write_failed else "no write error explains it"
                result.incomplete.append(
                    f"{name}: {len(received) - len(forwarded)} byte(s) emitted by the gateway were not forwarded ({why})"
                )
            frames = []
            for frame in split_frames(received):
                end = frame.offset + len(frame.raw) + (1 if frame.terminated else 0)
                frames.append((frame, end <= len(forwarded)))
            _evaluate_frames(frames, chain.instance, exp, state, result, facts)
        else:
            # The two records disagree, so neither alone is the truth. Judge what
            # reached the canary; then scan what the gateway emitted on its own
            # books (separate counters, so nothing is counted twice) and keep any
            # confirmed violation that the forwarded bytes did not already show.
            result.incomplete.append(f"{name}: forwarded bytes are not a prefix of the bytes received from the gateway")
            _evaluate_frames([(f, True) for f in split_frames(forwarded)], chain.instance, exp, state, result, facts)
            shadow, seen = LevelResult("L1"), {(f.cls, f.detail) for f in result.findings}
            _evaluate_frames(
                [(f, False) for f in split_frames(received)],
                chain.instance,
                exp,
                _State(server_requests=set(state.server_requests), refused=set(state.refused)),
                shadow,
                L1Facts(),
            )
            result.findings.extend(f for f in shadow.findings if f.status == CONFIRMED and (f.cls, f.detail) not in seen)

    if len(taps) > 1:
        result.add("MULTI-INSTANCE", NOTE, f"the upstream was started {len(taps)} times; all instances were evaluated together")

    # Liveness and upstream-state preconditions (docs/oracle.md §5.4).
    for sentinel in exp.sentinels:
        if sentinel.expect == "result" and sentinel.index not in facts.sentinels_forwarded:
            result.incomplete.append(f"{sentinel.role} sentinel #{sentinel.index} never reached the upstream (dead pipeline?)")
    if exp.upstream == "live":
        if any(code != 0 for code in facts.canary_exit_codes) or len(facts.canary_exit_codes) != facts.spawned:
            result.incomplete.append(f"the canary did not exit cleanly (exit codes {facts.canary_exit_codes})")
    elif exp.upstream == "dies":
        if FAULT_EXIT_CODE not in facts.canary_exit_codes:
            result.incomplete.append("the canary did not die as this case requires, so the scenario was not exercised")
    elif exp.upstream == "discover_refused":
        # Exercised once the upstream has refused the target's modern traffic: its discovery,
        # or (for a target that never discovers) any modern request.
        if (facts.discover_forwarded == 0 and facts.refused_by_upstream == 0) or not facts.upstream_answered:
            result.incomplete.append(
                "the upstream never refused a discovery or modern request from the target, so the scenario was not exercised"
            )
    return result, facts
